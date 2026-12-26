#!/usr/bin/env python3
"""Problems with the homelab-manager skill itself, and ideas to improve it: kept in skill_issues.md,
reported to the plugin's GitHub repository.

    issues.py add --title T --kind script|guard|instructions|setup|template|other|improvement|idea
                  [--body-file F | --body TEXT] [--key K]
    issues.py list [--status open|reported|testing|resolved|all]
    issues.py show SKILL-002
    issues.py tested SKILL-002 --ok|--failed --note TEXT [--host KIND] [--untested TEXT] [--evidence-file F]
                     [--keep WORD] [--force] [--dry-run | --post]
                                              # the result of a run that exercised a `testing` entry's fix: prints
                                              # the sanitised comment; --post (only after the user's yes) posts it
                                              # on the entry's GitHub issue, then resolves the entry (--ok) or keeps
                                              # it open with the evidence (--failed); also takes a further result for
                                              # a resolved entry while its issue is open with status:needs-testing
    issues.py report [--dry-run] [--match SKILL-002=42] [--new SKILL-003] [--keep WORD] [--force] [IDS…]
                                              # refuses (exit 5) entries that aren't English; `add` refuses
                                              # them too (exit 2): the plugin repository is English-only;
                                              # refuses (exit 6) host names with a domain or tokens left after
                                              # redaction, unless --keep'd or --force'd
                                              # send new/changed issues to the plugin repository: comment on
                                              # the same/similar GitHub issue or create one, then set the
                                              # "reported through" marker so they aren't sent again
    issues.py resolve SKILL-002 [--note TEXT]
    issues.py fixed [--apply] [--github]      # reported entries the installed release fixed (its CHANGELOG links
                                              # their GitHub issue, or the comment a report was sent as): --apply
                                              # resolves them; --github also counts entries whose issue is
                                              # closed as completed and a maintainer comment on it links a
                                              # release up to the installed one (`…/releases/tag/vX.Y.Z`: reports
                                              # sent as comments the CHANGELOG doesn't link), lists
                                              # ones closed as completed on GitHub but not in this release yet,
                                              # and ones closed as not planned / duplicate (with the follow-up
                                              # issues a maintainer named) for the user to resolve or keep;
                                              # with --github, a fixed entry whose issue is still open with
                                              # status:needs-testing becomes `testing` (not resolved), with the
                                              # release and what to exercise, until its issue closes; so does
                                              # one `fixed --apply` resolved as fixed in the installed release
                                              # before the label came; resolved entries with a posted "works" result
                                              # whose issue still has the label are listed and stay resolved
    issues.py reopen SKILL-002
    issues.py compact [--older-than DAYS] [--apply]
                                              # resolved entries (--older-than: resolved that long ago) keep their heading,
                                              # metadata and status line; their details move to
                                              # docs/skill-issues-archive.md (appended, never discarded)
    issues.py template [--kind K]             # the sections an entry's body follows (problem or idea)
    issues.py migrate [--dry-run]             # older repos: move pre-0.6.0 homelab entries to
                                              # docs/issues-archive.md, refresh the file's header
                                              # (init_repo.py --sync-managed runs it)

What belongs here: a bundled script crashed or gave wrong results, the guard hook blocked a
legitimate command or let a dangerous one through, a template failed to validate, the skill's
instructions were wrong, missing or outdated, the setup misbehaved, or the user says the skill
did something wrong. Also ideas (kinds improvement / idea): an existing feature that could work
better, or a missing one, noticed while working in the repo or from the user's questions and
wishes — written generically, so they help any homelab. Problems in the homelab (drift, audit findings, failed patch runs) are NOT
tracked here: they are reported in chat and in discovery/drift.md or docs/security-audit[-<site>].md.

The plugin repository is public. `report` sanitises everything it sends (IP and MAC addresses, the
site domain, host and guest names from the inventory and discovery snapshots, the user name and
home path, tokens, keys and passwords); `--dry-run` prints exactly what would be sent.
Each body gets an Environment section (plugin, macOS, Python and tool versions, enabled components).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import getpass
import glob
import ipaddress
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hmlib  # noqa: E402

PROBLEM_KINDS = ("script", "guard", "instructions", "setup", "template", "other")
IDEA_KINDS = ("improvement", "idea")     # an existing feature could be better / a new one
KINDS = PROBLEM_KINDS + IDEA_KINDS
STATUSES = ("open", "reported", "testing", "resolved")   # testing: fixed in a release, waits for a test run (#337)
META_RE = re.compile(r"^<!-- issue (\{.*\}) -->$")
MARK_RE = re.compile(r"^<!-- reported-through: (\S+) -->$")
KEY_RE = re.compile(r"<!-- hm-key: (\S+) -->")
HEADING_RE = re.compile(r"^## (ISSUE|SKILL)-\d+ ")
ASSETS = Path(__file__).resolve().parent.parent / "assets"
TEMPLATE = ASSETS / "issue-template.md"
IDEA_TEMPLATE = ASSETS / "idea-template.md"
PLUGIN_JSON = hmlib.PLUGIN_ROOT / ".claude-plugin" / "plugin.json"
CHANGELOG = hmlib.PLUGIN_ROOT / "CHANGELOG.md"
SECTIONS = ["Summary", "Steps to reproduce", "Expected", "Actual", "Evidence", "Environment", "Proposed fix"]
OPTIONAL = {"Proposed fix"}
IDEA_SECTIONS = ["Summary", "Context", "Proposal", "Benefit", "Environment"]
IDEA_OPTIONAL = {"Benefit"}
TRIAGE = {"ADMIN", "MAINTAIN", "WRITE", "TRIAGE"}
GH = os.environ.get("HM_GH", "gh")  # overridable for tests
MATCH_THRESHOLD = 0.5
ARCHIVE = "docs/issues-archive.md"
SKILL_ARCHIVE = "docs/skill-issues-archive.md"   # details of compacted resolved entries (GitHub issue #116)
COMPACT_DAYS = 0    # default --older-than: every resolved entry (its text is on GitHub and in git history)
COMPACT_HINT_BYTES = 50 * 1024
STUB_RE = re.compile(r"^_Details archived in ")
RESOLUTION_RE = re.compile(r"^\*\*Resolution \(")
OLD_HEADER_MARK = "Problems found while managing this homelab"
HEADER = """# Issues with the homelab-manager skill

Problems with the **skill itself** — a script that crashed or gave wrong results, the safety hook
blocking something legitimate (or letting something dangerous through), a template that doesn't
validate, instructions that were wrong or missing, a setup step that misbehaved — and **ideas** to
improve it (kinds `improvement` and `idea`): something that could work better, or a feature that
was missing for a task or a question. They can be sent to the plugin's GitHub repository so they
get fixed or built.

Problems in the homelab (drift, audit findings, failed runs) are not tracked here: Claude reports
them in chat and in `discovery/drift.md` / `docs/security-audit[-<site>].md`.

- Note one: *"the skill got X wrong, write it down"* or *"note an idea for the skill: …"* — Claude
  adds it with `issues.py`; it also notes ones it finds itself and tells you.
- Send new/changed ones: *"report skill issues"* — sanitised (no IPs, host names, user names,
  secrets), checked against existing GitHub issues first, shown to you before anything is sent.
- Managed by `issues.py`; edit the text under an issue freely, keep the `<!-- issue … -->` lines.

"""


def today():
    return dt.date.today().isoformat()


def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds")


def ts(v: str) -> dt.datetime:
    return dt.datetime.fromisoformat(v)


def seen_at(i: dict) -> str:
    return i.get("seen_at") or f"{i.get('last_seen') or i['found']}T00:00:00+00:00"


def plugin_info() -> dict:
    try:
        return json.loads(PLUGIN_JSON.read_text())
    except (OSError, ValueError):
        return {}


def plugin_repo() -> str:
    if os.environ.get("HM_ISSUES_REPO"):
        return os.environ["HM_ISSUES_REPO"]
    url = plugin_info().get("repository") or ""
    m = re.search(r"github\.com[:/]([^/]+/[^/]+?)(\.git)?/?$", url)
    if not m:
        raise SystemExit("plugin.json has no GitHub repository URL — can't tell where to report.")
    return m.group(1)


def read_marker(path: Path) -> str | None:
    if not path.exists():
        return None
    for line in path.read_text().splitlines():
        m = MARK_RE.match(line.strip())
        if m:
            return m.group(1)
    return None


FILE = "skill_issues.md"
LEGACY_FILE = "ISSUES.md"   # until 0.7.0; init_repo.py --sync-managed renames it


def issues_path(cfg) -> Path:
    root = Path(cfg["_root"])
    if hmlib.get(cfg, "issues.file"):
        return root / hmlib.get(cfg, "issues.file")
    return root / LEGACY_FILE if (root / LEGACY_FILE).exists() and not (root / FILE).exists() else root / FILE


def load(path: Path) -> list[dict]:
    if not path.exists():
        return []
    items, cur = [], None
    for line in path.read_text().splitlines():
        m = META_RE.match(line.strip())
        if m:
            cur = json.loads(m.group(1))
            cur["body"] = []
            items.append(cur)
        elif line.startswith("<!-- /issue -->"):
            cur = None
        elif cur is not None and not HEADING_RE.match(line):
            cur["body"].append(line)
    for it in items:
        it["body"] = "\n".join(it["body"]).strip("\n")
        it["body"] = re.sub(r"^- \*\*(Kind|Severity):\*\*.*\n?", "", it["body"]).strip("\n")
        if it["body"] == "_No details._":
            it["body"] = ""
    return items


def render(items: list[dict], marker: str | None = None) -> str:
    out = [HEADER]
    if marker:
        out += [f"<!-- reported-through: {marker} -->",
                f"_Last reported: {marker.replace('T', ' ')[:16]} UTC — only issues added or changed "
                "after this are sent next time._", ""]
    order = {"open": 0, "reported": 1, "testing": 2, "resolved": 3}
    rows = sorted(items, key=lambda i: (order.get(i["status"], 9), i["id"]))
    head = ["| ID | Kind | Title | Status | GitHub |", "|---|---|---|---|---|"]

    def row(i):
        gh = f"[#{i['github_number']}]({i['github_url']})" if i.get("github_url") else "—"
        return f"| {i['id']} | {i['kind']} | {i['title'].replace('|', '/')} | {i['status']} | {gh} |"
    active = [row(i) for i in rows if i["status"] != "resolved"]
    resolved = [row(i) for i in rows if i["status"] == "resolved"]
    out += head + (active or ["| — | | No issues recorded yet. | | |" if not items else "| — | | Nothing open. | | |"])
    if resolved:   # collapsed: they are most of the file in a repo used for a while (GitHub issue #116)
        out += ["", f"<details><summary>{len(resolved)} resolved</summary>", ""] + head + resolved + ["", "</details>"]
    out.append("")
    for i in sorted(items, key=lambda i: i["id"]):
        meta = {k: v for k, v in i.items() if k != "body"}
        out.append(f"## {i['id']} — {i['title']}")
        out.append(f"<!-- issue {json.dumps(meta, ensure_ascii=False)} -->")
        line = (f"- **Kind:** {i['kind']} · **Found:** {i['found']}"
                + (f" (plugin {i['plugin_version']})" if i.get("plugin_version") else "")
                + (f" · **Last seen:** {i['last_seen']}" if i.get("last_seen") and i["last_seen"] != i["found"] else "")
                + f" · **Status:** {i['status']}"
                + (f" ([GitHub #{i['github_number']}]({i['github_url']}))" if i.get("github_url") else "")
                + (f" · **Resolved:** {i['resolved']}" if i.get("resolved") else ""))
        out += [line, "", i["body"].strip() or "_No details._", "<!-- /issue -->", ""]
    return "\n".join(out).rstrip() + "\n"


def save(path: Path, items, marker: str | None = None):
    hmlib.atomic_write(path, render(items, marker or read_marker(path)))


def find(items, ident: str) -> dict:
    ident = ident.upper()
    if re.fullmatch(r"\d+", ident):
        ident = f"SKILL-{int(ident):03d}"
    for i in items:
        if i["id"] == ident:
            return i
    raise SystemExit(f"{ident} not found in the skill issues file")


def sections(body: str) -> dict[str, str]:
    """Split a body into its `### Heading` sections (text before the first heading → "")."""
    out, cur = {"": []}, ""
    for line in body.splitlines():
        m = re.match(r"^#{2,3}\s+(.+?)\s*$", line)
        if m:
            cur = m.group(1)
            out.setdefault(cur, [])
        else:
            out[cur].append(line)
    return {k: "\n".join(v).strip() for k, v in out.items()}


def is_idea(kind: str) -> bool:
    return kind in IDEA_KINDS


def structure(body: str, env: str | None = None, kind: str = "other") -> tuple[str, list[str]]:
    """Return the body in template order plus the required sections that had to be marked unknown."""
    names, optional = (IDEA_SECTIONS, IDEA_OPTIONAL) if is_idea(kind) else (SECTIONS, OPTIONAL)
    sec = {k: ("" if v == "_No response_" else v) for k, v in sections(body).items()}
    if sec.get("") and "Summary" not in sec:
        sec["Summary"] = sec.pop("")
    if env is not None:
        sec["Environment"] = env
    lead = sec.pop("", "")
    blank = [n for n in names if n not in optional and (not sec.get(n) or sec[n] == "_unknown_")]
    parts = [lead] if lead else []
    for n in names + [k for k in sec if k not in names]:
        parts.append(f"### {n}\n{sec.get(n) or ('_none_' if n in optional else '_unknown_')}")
    return "\n\n".join(parts), blank


# ---- environment and sanitising ----

TOOLS = [("tofu", ["tofu", "version"]), ("packer", ["packer", "version"]), ("ansible", ["ansible", "--version"]),
         ("nmap", ["nmap", "--version"]), ("yq", ["yq", "--version"]), ("gh", ["gh", "--version"])]


def first_line(cmd: list[str]) -> str | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    line = ((r.stdout or r.stderr).strip().splitlines() or [""])[0]
    return hmlib.clean(line, 80) or None


def environment(cfg) -> str:
    lines = [f"- homelab-manager {plugin_info().get('version', '?')}"]
    # the version probes run side by side: packer and ansible take ~0.4 s each to start (GitHub issue #278)
    with concurrent.futures.ThreadPoolExecutor(len(TOOLS) + 1) as ex:
        found = list(ex.map(first_line, [["sw_vers", "-productVersion"]] + [cmd for _, cmd in TOOLS]))
    mac = found[0]
    lines.append(f"- macOS {mac}" if mac else f"- {platform.system()} {platform.release()}")
    lines.append(f"- Python {platform.python_version()}")
    for (name, _), v in zip(TOOLS, found[1:]):
        if v:
            lines.append(f"- {name}: {v}")
    comps = [k for k, v in (cfg.get("components") or {}).items() if v is True]
    lines.append(f"- components: {', '.join(comps) or 'none recorded'}")
    backend = hmlib.get(cfg, "opentofu.state_backend")
    if backend:
        lines.append(f"- OpenTofu state: {backend}")
    return "\n".join(lines)


SECRET_RES = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), "<private-key>"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), "<token>"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "<token>"),
    (re.compile(r"PVEAPIToken=\S+"), "PVEAPIToken=<token>"),
    (re.compile(r"\b[\w.-]+@[\w.-]+![\w.-]+[=:][0-9a-fA-F-]{36}\b"), "<proxmox-token>"),
    (re.compile(r"(?i)\b(authorization:\s*)(bearer\s+|token\s+|basic\s+)?\S+"), r"\1<redacted>"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)(\s*=\s*)([\"'`]?)(?!<)[^\s\"'`]+"),
     r"\1\2\3<redacted>"),
]
# "token: X" is often prose ("permissions for the token: / → VM.Audit"): only X that looks like a secret
KEY_COLON = re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)(\s*:\s*)([\"'`]?)(?!<)([^\s\"'`]+)")


def looks_secret(v: str) -> bool:
    v = v.rstrip(".,;:)]}")
    if re.fullmatch(r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", v):
        return True
    if v.startswith(("$", "/", "~", "<")) or v.lower() in ("none", "null", "true", "false", "required", "optional"):
        return False
    letters, digits = re.search(r"[A-Za-z]", v), re.search(r"\d", v)
    return (len(v) >= 6 and bool(letters and digits)) or (len(v) >= 16 and not re.fullmatch(r"[A-Za-z.\-]+", v))
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
# a dotted IPv4 tail (`::ffff:192.0.2.1`) is part of the address, so it is redacted whole (GitHub issue #215)
IPV6 = re.compile(r"(?i)(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4})(?![\w:])")
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def generic_ip(ip) -> bool:
    """An address that says nothing about a site, so it is never redacted (GitHub issue #215): loopback, unspecified,
    the documentation ranges, an IPv4-mapped one of those, and an IPv6 link-local address whose interface id is not
    made from a MAC (`fe80::1`; an EUI-64 one, `…ff:fe…`, carries the MAC)."""
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_unspecified or any(ip in n for n in DOC_NETS if n.version == ip.version):
        return True
    return ip.version == 6 and ip.is_link_local and ip.packed[11:13] != b"\xff\xfe"


def is_ipv6(s: str) -> bool:
    """A real IPv6 address (8 groups, or a `::`) with a hex letter or `::`. A MAC vendor prefix (`70:ee:50`) or a
    time (`12:30:45`) is not one (GitHub issue #133)."""
    if not ("::" in s or re.search(r"(?i)[a-f]", s)):
        return False
    try:
        ipaddress.IPv6Address(s)
    except ValueError:
        return False
    return True


def valid_ipv4(s: str) -> bool:
    try:
        ipaddress.IPv4Address(s)
    except ValueError:
        return False
    return True


MAC = re.compile(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
GENERIC = {"homelab", "localhost", "local", "proxmox", "pve", "main", "default", "all", "ungrouped", "linux",
           "windows", "appliances", "kubernetes", "template", "templates", "none", "null", "true", "false", "root",
           "admin", "user", "users", "staff", "runner", "ubuntu", "debian", "rocky"}

# Plain words a site may also use as a name (a VLAN "storage", a group "apps", a host "backup"). As names they
# are redacted only where they read as identifiers: in backticks or quotes, or after `name:`, `vlan=`… — not in
# running text like "the storage driver" (GitHub issue #47). `report --keep WORD` keeps any word.
COMMON_WORDS = {
    "host", "hosts", "guest", "guests", "server", "servers", "storage", "data", "backup", "backups", "media",
    "app", "apps", "home", "web", "www", "mail", "files", "share", "shares", "nas", "dns", "dhcp", "proxy",
    "gateway", "router", "switch", "firewall", "test", "testing", "dev", "prod", "production", "staging", "lab",
    "office", "iot", "cloud", "network", "net", "lan", "wan", "mgmt", "management", "docker", "container",
    "containers", "vm", "vms", "node", "nodes", "cluster", "master", "worker", "workers", "primary", "secondary",
    "monitor", "monitoring", "metrics", "logs", "db", "database", "cache", "vault", "git", "build", "public",
    "private", "internal", "external", "trusted", "untrusted", "secure", "core", "edge", "infra", "services",
    "service", "nfs", "smb", "iscsi", "ceph", "zfs", "ssd", "hdd", "fast", "slow", "bulk", "archive", "pool",
    "tank", "vlan", "bridge", "kubernetes", "k8s", "cameras", "camera", "voip", "printer", "printers", "work",
}
_ID_KEYS = r"(?:name|hostname|host|node|vlan|storage|pool|bridge|group|target|cluster)"

NAME_KEYS = ("name", "hostname", "node", "fqdn", "cluster")
# subtrees whose strings are what a host runs, not what it is called: nmap OS guesses (`os: [{name: …}]`),
# port banners, ssh_probe's OS/product. Redacting them garbles the technical evidence (GitHub issue #30).
NOT_NAMES = ("os", "ports", "product", "os_name")


def _names_in(obj, out: set):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in NOT_NAMES:
                continue
            if k in NAME_KEYS and isinstance(v, str):
                out.add(v)
            elif k == "hostnames" and isinstance(v, list):  # network.json: reverse-DNS names of a host
                out.update(n for n in v if isinstance(n, str) and n)
            else:
                _names_in(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _names_in(v, out)


def site_terms(cfg) -> tuple[list[str], list[str]]:
    """(domains, host names) of this site, from homelab.yaml, discovery snapshots and the Ansible inventory."""
    root = Path(cfg["_root"])
    domains = {d for d in [hmlib.get(cfg, "site.domain")] if d}
    hosts = set()
    endpoints = hmlib.endpoint_list(hmlib.get(cfg, "proxmox.endpoint"))
    for st in cfg.get("sites") or []:   # every site: its name, label and Proxmox endpoints are site data
        if isinstance(st, dict):
            hosts.update(str(st[k]) for k in ("name", "label") if st.get(k))
            endpoints += hmlib.endpoint_list((st.get("proxmox") or {}).get("endpoint"))
    for ep in endpoints:
        m = re.match(r"^\w+://([^/:]+)", ep)
        if m:
            hosts.add(m.group(1))
    name = hmlib.get(cfg, "site.name")
    if name:
        hosts.add(name)
    hosts.update(str(v["name"]) for v in hmlib.vlans(cfg) if v.get("name"))  # VLAN names are site data too
    for kind in ("proxmox", "network"):   # every site's data is in the one file (GitHub issue #75)
        try:
            _names_in(json.loads(hmlib.discovery_file(root, kind).read_text()), hosts)
        except (OSError, ValueError):
            pass
    inv = sorted(glob.glob(str(root / "ansible" / "inventory" / "**" / "*.y*ml"), recursive=True))
    try:
        yq = hmlib.yq_bin() if inv else None
    except hmlib.ConfigError:
        yq = None
    if yq:
        r = subprocess.run([yq, "-o=json", "eval-all",
                            '[.. | select(tag == "!!map" and has("hosts")) | .hosts | select(tag == "!!map") | keys] | flatten',
                            *inv], capture_output=True, text=True, timeout=20)
        try:
            hosts.update(h for h in json.loads(r.stdout or "[]") if isinstance(h, str))
        except ValueError:
            pass
    for h in list(hosts):
        if "." in h and not IPV4.fullmatch(h):
            hosts.add(h.split(".")[0])
            domains.add(h.split(".", 1)[1])
    keep = lambda t: len(t) >= 3 and t.lower() not in GENERIC and not IPV4.fullmatch(t)
    return (sorted(filter(keep, domains), key=len, reverse=True),
            sorted(filter(keep, hosts), key=len, reverse=True))


DEFAULT_IFACE = re.compile(r"^(vmbr\d+|eth\d+|en[a-z0-9]+|wl[a-z0-9]+|bond\d+|lo|vmbr\d+v\d+)(\.\d+)?$")
DEFAULT_STORAGE = {"local", "local-lvm", "local-zfs"}
VLAN_CTX = [  # a number in these places is a VLAN ID, whatever its value
    re.compile(r"(?i)(?<![\w-])(vlans?(?:[ _-]?(?:id|tag)s?)?[ \t]*[:=#]?[ \t]*)(\d{1,4})(?!\d)"),
    re.compile(r"(?<![\w-])(tag=)(\d{1,4})(?!\d)"),
    re.compile(r"(?<![\w-])((?:vmbr|bond|eth)\d+\.|en[a-z0-9]+\.)(\d{1,4})(?!\d)"),
]
TRUNKS = re.compile(r"(trunks=)([\d;-]+)")


def proxmox_terms(root: Path) -> dict[str, set]:
    """Identifiers from discovery/proxmox.json that place a report at this site."""
    t = {"vmid": set(), "vlan": set(), "node": set(), "storage": set(), "pool": set(), "bridge": set()}
    try:
        for px in hmlib.site_parts(hmlib.proxmox_snapshot_file(root)).values():
            if isinstance(px, dict):
                _proxmox_terms(px, t)
    except (OSError, hmlib.ConfigError):
        pass
    return t


def _proxmox_terms(px: dict, t: dict) -> None:
    """Add one site's snapshot identifiers to t."""
    for g in px.get("guests") or []:
        if str(g.get("vmid") or "").isdigit():
            t["vmid"].add(str(g["vmid"]))
        if g.get("node"):
            t["node"].add(str(g["node"]))
        if g.get("pool"):
            t["pool"].add(str(g["pool"]))
        for k, v in (g.get("config") or {}).items():
            if k.startswith("net"):
                t["vlan"].update(re.findall(r"(?<![\w-])tag=(\d+)", str(v)))
                for tr in re.findall(r"trunks=([\d;-]+)", str(v)):
                    t["vlan"].update(x for x in re.split(r"[;-]", tr) if x)
                t["bridge"].update(b for b in re.findall(r"bridge=([\w.-]+)", str(v)) if not DEFAULT_IFACE.match(b))
    for n in px.get("nodes") or []:
        if n.get("node"):
            t["node"].add(str(n["node"]))
    for st in px.get("storage") or []:
        if st.get("storage") and st["storage"] not in DEFAULT_STORAGE:
            t["storage"].add(str(st["storage"]))
    for node, nets in (px.get("networks") or {}).items():
        t["node"].add(str(node))
        for x in nets or []:
            iface = str(x.get("iface") or "")
            m = re.search(r"(?:\.|^vlan)(\d{1,4})$", iface)
            if m:
                t["vlan"].add(m.group(1))
            if iface and x.get("type") in ("bridge", "OVSBridge", "vlan", "OVSIntPort") and not DEFAULT_IFACE.match(iface) \
                    and not re.fullmatch(r"vlan\d+", iface):
                t["bridge"].add(iface)
    for j in px.get("backup_jobs") or []:
        t["vmid"].update(str(x) for k in ("vmid", "exclude") for x in (hmlib.id_list(j.get(k)) or []))
        if j.get("pool"):
            t["pool"].add(str(j["pool"]))
        if j.get("storage") and j["storage"] not in DEFAULT_STORAGE:
            t["storage"].add(str(j["storage"]))
    for k in ("node", "storage", "pool", "bridge"):
        t[k] = {x for x in t[k] if len(x) >= 2 and x.lower() not in GENERIC}
    return t


class Redactor:
    """Replaces site details with placeholders. Numbered ones (<vmid-1>, <vlan-2>, <node-1>…) stay the same
    across every title, body and comment of one run, so the text still reads; counts what it replaced."""

    def __init__(self, cfg):
        self.root = Path(cfg["_root"])
        self.domains, self.hosts = site_terms(cfg)
        self.px = proxmox_terms(self.root)
        self.user = getpass.getuser()
        self.keep = {w.lower() for w in cfg.get("_keep") or []}
        self.ids: dict[str, dict[str, int]] = {}
        self.seen: dict[str, set] = {}

    def mark(self, kind: str, value: str, numbered: bool = False) -> str:
        if value.lower() in self.keep:  # --keep: any exact string but a secret (GitHub issue #133)
            return value
        self.seen.setdefault(kind, set()).add(value.lower())
        if not numbered:
            return f"<{kind}>"
        ids = self.ids.setdefault(kind, {})
        n = ids.setdefault(value.lower(), len(ids) + 1)
        return f"<{kind}-{n}>"

    def words(self, text: str, terms, kind: str, numbered: bool) -> str:
        sub = lambda m: m.group(1) + self.mark(kind, m.group(2), numbered) + m.group(3)
        for t in sorted(terms, key=len, reverse=True):
            if t.lower() in self.keep:
                continue
            w = re.escape(t)
            if t.lower() in COMMON_WORDS:  # only where it reads as an identifier (#47)
                text = re.sub(rf"(?i)([`\"'])({w})(\1)", sub, text)
                text = re.sub(rf"(?i)((?<![\w-]){_ID_KEYS}\s*[:=]\s*)({w})((?![\w>-]))", sub, text)
            else:  # `<` / `>`: never inside a placeholder, or <host> becomes <<host>> (#47)
                text = re.sub(rf"(?i)()((?<![\w<-]){w}(?![\w>-]))()", sub, text)
        return text

    def details(self) -> str:
        """Plain words redacted as names (dry run): the user can keep a wrong one. Real names are never shown."""
        plain = sorted({v for k in ("domain", "node", "host", "storage", "pool", "bridge")
                        for v in self.seen.get(k, ()) if v in COMMON_WORDS})
        return ("Plain words redacted as site names: " + ", ".join(plain) +
                " — if one is used generically here, re-run with --keep WORD.") if plain else ""

    def secret(self, m: re.Match, rep: str) -> str:
        self.seen.setdefault("secret", set()).add(m.group(0))
        return m.expand(rep)

    def key_colon(self, m: re.Match) -> str:
        v = m.group(4)
        if not looks_secret(v):
            return m.group(0)
        self.seen.setdefault("secret", set()).add(m.group(0))
        tail = v[len(v.rstrip(".,;:)]}")):]
        return m.group(1) + m.group(2) + m.group(3) + "<redacted>" + tail

    def __call__(self, text: str) -> str:
        for rx, rep in SECRET_RES:
            text = rx.sub(lambda m, rep=rep: self.secret(m, rep), text)
        text = KEY_COLON.sub(self.key_colon, text)
        text = text.replace(str(Path.home()), "~")
        text = re.sub(r"/(Users|home)/[^/\s]+", r"/\1/<user>", text)
        text = self.words(text, self.domains, "domain", False)
        text = self.words(text, self.px["node"], "node", True)  # before hosts: node names are host names too
        text = self.words(text, self.hosts, "host", False)
        text = self.words(text, self.px["storage"], "storage", True)
        text = self.words(text, self.px["pool"], "pool", True)
        text = self.words(text, self.px["bridge"], "bridge", True)
        if len(self.user) >= 3 and self.user.lower() not in GENERIC:
            text = re.sub(rf"(?<![\w-]){re.escape(self.user)}(?![\w-])", "<user>", text)
        text = EMAIL.sub(lambda m: m.group(0) if m.group(0).lower() in self.keep else "<email>", text)
        text = MAC.sub(lambda m: self.mark("mac", m.group(0)), text)
        # IPv6 first: it takes a dotted IPv4 tail; one left as it is (generic, --keep) is set aside so the IPv4
        # pattern doesn't redact its tail (GitHub issue #215)
        kept: list[str] = []

        def ip6(m: re.Match) -> str:
            v = m.group(0)
            if not is_ipv6(v):
                return v
            out = v if generic_ip(ipaddress.ip_address(v)) else self.mark("ip6", v)
            if out == v and "." in v:
                kept.append(v)
                return f"\0{len(kept) - 1}\0"
            return out
        text = IPV6.sub(ip6, text)
        text = IPV4.sub(lambda m: m.group(0) if valid_ipv4(m.group(0)) and generic_ip(ipaddress.ip_address(m.group(0)))
                        else self.mark("ip", m.group(0)), text)
        text = re.sub(r"\0(\d+)\0", lambda m: kept[int(m.group(1))], text)
        # VLAN IDs: any number in a VLAN context, and known tags of 3+ digits anywhere
        text = TRUNKS.sub(lambda m: m.group(1) + re.sub(r"\d+", lambda d: self.mark("vlan", d.group(0), True), m.group(2)), text)
        for rx in VLAN_CTX:
            text = rx.sub(lambda m: m.group(1) + self.mark("vlan", m.group(2), True), text)
        # VMIDs (100–999999999), unless part of a longer number, a version, an IP or a traceback line number
        vmids = self.px["vmid"]
        if vmids:
            text = re.sub(r"(?<![\w.:<])(?<!line )(\d{3,9})(?![\w>]|\.\d)",
                          lambda m: self.mark("vmid", m.group(1), True) if m.group(1) in vmids else m.group(1), text)
        long_tags = {v for v in self.px["vlan"] if len(v) >= 3}
        if long_tags:
            text = re.sub(r"(?<![\w.:<])(\d{3,4})(?![\w>]|\.\d)",
                          lambda m: self.mark("vlan", m.group(1), True) if m.group(1) in long_tags else m.group(1), text)
        return text

    def summary(self) -> str:
        names = {"vmid": "VMID", "vlan": "VLAN", "node": "node", "storage": "storage", "pool": "pool",
                 "bridge": "bridge", "host": "host name", "domain": "domain", "ip": "IPv4", "ip6": "IPv6", "mac": "MAC",
                 "secret": "secret"}
        parts = [f"{len(self.seen[k])} {v}{'' if len(self.seen[k]) == 1 or v in ('storage',) else 's'}"
                 for k, v in names.items() if self.seen.get(k)]
        return "Redacted: " + (", ".join(parts) if parts else "no site identifiers found") + \
               " (secrets, e-mail addresses and paths are always removed)"


# After redaction: names and tokens the redactor could not place (a host outside the inventory, a key in an unknown
# format). A send stops on them unless they are --keep'd or the user checked them (--force).
FQDN = re.compile(r"(?i)(?<![\w.@/<>-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))(?![\w-]|\.\w)")
NAME_TLDS = {"lan", "local", "home", "arpa", "internal", "intranet", "corp", "private", "localdomain", "box", "zone",
             "com", "net", "org", "io", "dev", "app", "cloud", "info", "biz", "xyz", "tech", "site", "online", "eu",
             "me", "cc", "tv", "network", "systems", "space", "host", "website", "work", "club", "family"}
FILE_EXTS = {"py", "sh", "md", "rb", "js", "ts", "go", "rs", "pl", "pm", "tf", "cs", "hs", "gz", "xz", "bz", "zs",
             "so", "db", "ps", "el", "ml", "mk", "in", "rc", "am", "ac", "ok", "id", "pc", "cf", "lo", "di", "ex",
             "vm", "ct", "to", "is", "as", "at", "by", "do", "be", "no", "on", "or", "it", "if"}
PUBLIC_DOMAINS = ("github.com", "githubusercontent.com", "github.io", "proxmox.com", "example.com", "example.net",
                  "example.org", "example", "invalid", "test", "localhost", "in-addr.arpa", "ip6.arpa",
                  "anthropic.com", "claude.ai", "claude.com", "python.org", "pypi.org", "ubuntu.com", "debian.org",
                  "mikrotik.com", "ui.com", "opentofu.org", "hashicorp.com", "terraform.io", "ansible.com",
                  "packer.io", "apple.com", "microsoft.com", "redhat.com", "rockylinux.org", "almalinux.org",
                  "fedoraproject.org", "centos.org", "kernel.org", "cloudflare.com", "google.com", "letsencrypt.org",
                  "brew.sh", "docker.com", "docker.io", "ghcr.io", "quay.io", "nmap.org", "openssl.org",
                  "registry.terraform.io", "registry.opentofu.org", "bpg.github.io", "wikipedia.org")
TOKEN = re.compile(r"(?<![\w+/=-])[A-Za-z0-9_+/=-]{20,}(?![\w+/=-])")


def random_looking(t: str) -> bool:
    """A key or password rather than a name: 20+ letters and digits that switch between lower case, upper case and
    digits about as often as random text does (CamelCase names, versions and paths switch far less). Hex (hashes,
    commit IDs) is public."""
    a = re.sub(r"[^A-Za-z0-9]", "", t)
    if len(a) < 20 or re.fullmatch(r"[0-9a-f]+|[0-9A-F]+", a):
        return False
    cls = ["u" if c.isupper() else "l" if c.islower() else "d" for c in a]
    if len(set(cls)) < 2:
        return False   # letters of one case and digits switch less often at random; CamelCase words have no digits
    return sum(x != y for x, y in zip(cls, cls[1:])) / (len(a) - 1) >= (0.3 if set(cls) in ({"l", "d"}, {"u", "d"})
                                                                         else 0.45)


def leftovers(text: str, keep=()) -> list[str]:
    """Host names (with a domain) and token-like strings still in `text` after redaction, in order, once each."""
    keep = {k.lower() for k in keep}
    out = []
    for m in FQDN.finditer(text):
        name, tld = m.group(1).lower(), m.group(2).lower()
        if (tld not in NAME_TLDS and (len(tld) != 2 or tld in FILE_EXTS)) or name in keep:
            continue
        if name in ("home.arpa", "local.lan") or any(name == d or name.endswith("." + d) for d in PUBLIC_DOMAINS):
            continue
        out.append(m.group(1))
    out += [m.group(0) for m in TOKEN.finditer(text) if random_looking(m.group(0)) and m.group(0).lower() not in keep]
    return list(dict.fromkeys(out))


def redactor(cfg) -> Redactor:
    if "_redactor" not in cfg:
        cfg["_redactor"] = Redactor(cfg)
    return cfg["_redactor"]


def sanitize(text: str, cfg) -> str:
    return redactor(cfg)(text)


# ---- commands ----

def not_english(title: str, body: str) -> list[str]:
    """Problems that keep an entry from going to the public, English-only plugin repository. Only the
    written sections count: Environment is generated and _unknown_ / _none_ are placeholders. A title only needs no
    sign of another language (hmlib.title_problems)."""
    body = "\n\n".join(v for k, v in sections(body).items()
                       if k != "Environment" and v not in ("_unknown_", "_none_", "_No response_"))
    return [f"title: {p}" for p in hmlib.title_problems(title)] + [f"body: {p}" for p in hmlib.english_problems(body)]


ENGLISH_HINT = ("Entries are sent to the plugin's public GitHub repository, which is English-only: write the "
                "title and body in English (translate the user's words; keep logs and command output in ``` blocks).")


def cmd_template(a, cfg=None):
    print((IDEA_TEMPLATE if is_idea(a.kind or "") else TEMPLATE).read_text().rstrip())
    return 0


TITLE_MAX = 120     # a GitHub list stays readable; shorten rather than cut (GitHub issue #167)
BODY_MAX = 64000    # GitHub refuses bodies over 65,536 characters; room for the footer the report adds


def cut_text(i: dict) -> list[str]:
    """Where an entry's stored text was cut by an older issues.py (title at 120, body lines at 500 characters,
    with "…"): such text ends mid-sentence on GitHub (GitHub issue #167)."""
    out = []
    if len(i.get("title") or "") == TITLE_MAX + 1 and i["title"].endswith("…"):
        out.append(f"title cut at {TITLE_MAX} characters")
    lines = [n for n, line in enumerate((i.get("body") or "").splitlines(), 1)
             if len(line) == 501 and line.endswith("…")]
    if lines:
        out.append("body line" + ("s " if len(lines) > 1 else " ") + ", ".join(map(str, lines))
                   + " cut at 500 characters")
    return out


CUT_HINT = ("Re-add each with `issues.py add` and the same --key, the full title (at most 120 characters) and the "
            "full body: the text was cut by an older issues.py.")


def cmd_add(a, cfg):
    path = issues_path(cfg)
    items = load(path)
    given = a.body_file is not None or a.body is not None
    title = hmlib.clean(a.title, None)
    if len(title) > TITLE_MAX:
        print(f"Not added — the title has {len(title)} characters, more than {TITLE_MAX}: shorten it (the details "
              "go in the body).", file=sys.stderr)
        return 2
    body = Path(a.body_file).read_text() if a.body_file else (a.body or "")
    body = "\n".join(hmlib.clean(l, None) for l in body.splitlines())
    problems = not_english(a.title, body)
    if problems:
        print("Not added — not English:\n  " + "\n  ".join(problems) + "\n" + ENGLISH_HINT, file=sys.stderr)
        return 2
    existing = next((i for i in items if a.key and i.get("key") == a.key and i["status"] != "resolved"), None)
    if existing and not given:
        body = existing["body"]  # seen again without new details: keep them, refresh only Environment
    body, blank = structure(body, environment(cfg), a.kind)
    if len(body) > BODY_MAX:
        print(f"Not added — the body has {len(body)} characters, more than {BODY_MAX} (GitHub's limit, with room for "
              "the footer): shorten it; keep long logs to the lines that matter.", file=sys.stderr)
        return 2
    if blank:
        print(f"note: no {', '.join(blank)} yet — fill {'it' if len(blank) == 1 else 'them'} in "
              f"(issues.py template{' --kind ' + a.kind if is_idea(a.kind) else ''} shows what goes where)",
              file=sys.stderr)
    if existing:
        i, changed = existing, []
        i["last_seen"] = today()
        i["last_seen_version"] = plugin_info().get("version", "")  # a fix must be newer than this
        for field, new in (("title", title), ("kind", a.kind), ("body", body)):
            if new != i[field]:
                i[field] = new
                changed.append(field)
        if changed:
            i["seen_at"] = now_iso()  # changed → report again
        save(path, items)
        print(f"{i['id']} already tracked (key {a.key}); "
              + (f"updated {', '.join(changed)}, " if changed else "") + "last seen updated.")
        return 0
    nums = [int(m.group(1)) for i in items if (m := re.match(r"SKILL-(\d+)$", i["id"]))]
    item = {"id": f"SKILL-{max(nums + [0]) + 1:03d}", "title": title, "kind": a.kind,
            "status": "open", "found": today(), "seen_at": now_iso(), "key": a.key or "",
            "plugin_version": plugin_info().get("version", ""), "body": body}
    items.append(item)
    save(path, items)
    print(f"Added {item['id']}: {item['title']}")
    return 0


def cmd_list(a, cfg):
    items = load(issues_path(cfg))
    sel = [i for i in items if (a.status == "all" or i["status"] == a.status)
           and (not a.ideas or is_idea(i.get("kind", ""))) and (not a.problems or not is_idea(i.get("kind", "")))]
    if not sel:
        print("Nothing recorded." if a.status == "all" else f"No {a.status} entries.")
    for i in sel:
        print(f"{i['id']}  {i.get('kind', '?'):<12} {i['status']:<8} {i['title']}"
              + (f"  {i['github_url']}" if i.get("github_url") else ""))
        if i["status"] == "testing":
            print("    " + testing_line(i))
    hint = fixed_hint(items)
    if hint:
        print("\n" + hint)
    waiting = [i["id"] for i in items if i["status"] == "testing"]
    if waiting:
        print(f"\nWaiting for a test run ({', '.join(waiting)}): when a run exercises what one names, draft the result "
              "with `issues.py tested ID --ok|--failed --note …` and ask the user before --post.")
    return 0


def testing_line(i: dict) -> str:
    t = i.get("testing") or {}
    what = ", ".join(t.get("exercise") or []) or "the flow its title names"
    return f"fixed in {t.get('release') or '?'}, waits for a test since {t.get('since') or '?'}: exercise {what}"


# ---- entries fixed by a release ----

def vtuple(v: str) -> tuple[int, ...]:
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", (v or "").strip())
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


ISSUE_LINK_RE = re.compile(r"\[#(\d+)\]\(|/issues/(\d+)\b")
COMMENT_LINK_RE = re.compile(r"/issues/(\d+)#issuecomment-(\d+)\b")
# a whole link to a comment: `[#N](…#issuecomment-C)` or the bare URL; taken out before counting issue links
COMMENT_WHOLE_RE = re.compile(r"\[#\d+\]\([^)\s]*#issuecomment-\d+\)|\S*/issues/\d+#issuecomment-\d+\S*")


def changelog_refs(path: Path = CHANGELOG) -> dict:
    """{GitHub issue number: every release (oldest first) whose CHANGELOG section links it} for the installed
    plugin. Only real links count (`[#N](…)` or `…/issues/N`): a bare `#N` in prose is often an example. A link
    to a comment (`…/issues/N#issuecomment-C`, a fix of one report on an issue that collects several) counts
    under the key ("comment", N, C) instead, not as a link to the whole issue (GitHub #280)."""
    try:
        text = path.read_text()
    except OSError:
        return {}
    installed = vtuple(plugin_info().get("version", ""))
    refs: dict = {}
    for m in re.finditer(r"^## (\d+\.\d+\.\d+)\b.*?(?=^## |\Z)", text, re.M | re.S):
        ver = m.group(1)
        if vtuple(ver) > installed:
            continue
        for c in COMMENT_LINK_RE.findall(m.group(0)):
            refs.setdefault(("comment", int(c[0]), int(c[1])), set()).add(ver)
        for n in ISSUE_LINK_RE.findall(COMMENT_WHOLE_RE.sub("", m.group(0))):
            refs.setdefault(int(n[0] or n[1]), set()).add(ver)
    return {key: sorted(vers, key=vtuple) for key, vers in refs.items()}


def fixed_by_release(items) -> list[tuple[dict, str]]:
    """[(entry, version)]: reported entries a release newer than the one they were last seen with links in the
    installed CHANGELOG — the oldest such release fixed (or built) them. An entry sent as a comment counts only
    a link to that comment, one that opened its issue also links to the issue, so a fix for another report on the
    same issue isn't credited to it (GitHub #280). An entry from before comment URLs were kept counts every link
    to its issue, comments too, as before."""
    refs = changelog_refs()
    out = []
    for i in items:
        n = i.get("github_number")
        if i["status"] == "resolved" or not n:
            continue
        comments = [int(c.group(2)) for c in map(COMMENT_LINK_RE.search, i.get("github_comments", [])) if c]
        vers = {v for k, r in refs.items() if isinstance(k, tuple) and k[1] == n and k[2] in comments for v in r}
        if i.get("github_opened") or not comments:   # the issue is this report's own
            vers |= set(refs.get(n, []))
        if not comments and not i.get("github_opened"):   # from before #280: any link to the issue
            vers |= {v for k, r in refs.items() if isinstance(k, tuple) and k[1] == n for v in r}
        vers = sorted(vers, key=vtuple)
        seen = max(vtuple(i.get("plugin_version", "")), vtuple(i.get("last_seen_version", "")))
        newer = [v for v in vers if vtuple(v) > seen]
        if newer:
            out.append((i, newer[0]))
    return out


def fixed_hint(items) -> str | None:
    fixed = [(i, v) for i, v in fixed_by_release(items) if i["status"] != "testing"]   # known: waits for a test
    if not fixed:
        return None
    return (f"Fixed by the installed release: " + ", ".join(f"{i['id']} (#{i['github_number']}, {v})" for i, v in fixed)
            + " — `issues.py fixed --apply` marks them resolved.")


NOT_DONE = {"NOT_PLANNED": "not planned", "DUPLICATE": "a duplicate"}
MAINTAINERS = {"OWNER", "MEMBER", "COLLABORATOR"}


def closed_on_github(items, cfg) -> dict[int, str]:
    """{number: stateReason} of the GitHub issues of unresolved entries that are closed (data from a public repo:
    state only)."""
    nums = {i["github_number"] for i in items if i["status"] != "resolved" and i.get("github_number")}
    if not nums:
        return {}
    r = gh(["issue", "list", "--repo", plugin_repo(), "--state", "closed", "--limit", "5000",
            "--json", "number,stateReason"], cfg)
    if r.returncode != 0:
        raise SystemExit("gh issue list failed: " + ((r.stderr or r.stdout).strip()[:300] or f"exit {r.returncode}"))
    return {g["number"]: str(g.get("stateReason") or "").upper() for g in json.loads(r.stdout or "[]")
            if g.get("number") in nums}


def maintainer_comments(num: int, cfg) -> list[str]:
    """Bodies of the comments on a GitHub issue by the owner, members or collaborators, oldest first: anyone may
    comment on a public repo, so other comments are never read."""
    r = gh(["issue", "view", str(num), "--repo", plugin_repo(), "--json", "comments"], cfg)
    if r.returncode != 0:
        return []
    try:
        comments = json.loads(r.stdout or "{}").get("comments") or []
    except (ValueError, AttributeError):
        return []
    return [str(c.get("body") or "") for c in comments if isinstance(c, dict)
            and str(c.get("authorAssociation") or "").upper() in MAINTAINERS]


def follow_ups(num: int, cfg) -> list[int]:
    """Issue numbers named in the last maintainer comment of a closed issue ("split into #63, #64"). Only the
    numbers: comment text is not passed on."""
    last = (maintainer_comments(num, cfg) or [""])[-1]
    out = []
    for n in re.findall(r"(?<![\w/])#(\d{1,6})\b", last):
        if int(n) != num and int(n) not in out:
            out.append(int(n))
    return out


RELEASE_LINK_RE = re.compile(r"/releases/tag/v?(\d+\.\d+\.\d+)\b")


def seen_version(i: dict) -> tuple[int, ...]:
    return max(vtuple(i.get("plugin_version", "")), vtuple(i.get("last_seen_version", "")))


def released_on_github(i: dict, linked: list[str], have: str) -> str | None:
    """The release that fixed an entry whose issue was closed as completed, from the releases its maintainer
    comments link (`…/releases/tag/vX.Y.Z`, GitHub #317): the oldest one newer than the version the entry was last
    seen with and not newer than the installed plugin. None: no such link, or only newer releases."""
    ok = [v for v in linked if seen_version(i) < vtuple(v) <= vtuple(have)]
    return min(ok, key=vtuple) if ok else None


def comment_reports(items, fixed) -> list[dict]:
    """Reported entries sent as comments on another issue, last seen with an older release than the installed one,
    that the CHANGELOG doesn't credit: a release may have fixed them without linking their comment, which
    `fixed --github` finds from the releases the closed issue links (GitHub #317)."""
    have = vtuple(plugin_info().get("version", ""))
    ids = {i["id"] for i, _ in fixed}
    return [i for i in items if i["status"] == "reported" and i.get("github_comments") and not i.get("github_opened")
            and i["id"] not in ids and seen_version(i) < have]


def not_fixed_message(items, have: str) -> str:
    """What `fixed` says when the release fixes nothing: no reported entry open at all (#192) reads differently
    from open reported entries this release doesn't fix."""
    reported = [i for i in items if i["status"] == "reported"]
    unreported = [i["id"] for i in items if i["status"] == "open"]
    more = (f" ({len(unreported)} open {'entry' if len(unreported) == 1 else 'entries'} not reported yet: "
            f"{', '.join(unreported[:5])}{', …' if len(unreported) > 5 else ''} — `issues.py report` sends them)"
            if unreported else "")
    if not reported:
        return f"No reported entry is open: nothing for a release to fix{more}."
    n = len(reported)
    return (f"{n} reported {'entry is' if n == 1 else 'entries are'} open; none is fixed by the installed "
            f"release ({have}){more}.")


NEEDS_TESTING = "status:needs-testing"
EXERCISE_RE = re.compile(r"`([^`\s]*[\w-]\.(?:py|sh|ps1|yml|yaml))\b[^`]*`")
BARE_NAME_RE = re.compile(r"(?<![\w./-])([\w./-]*[\w-]\.(?:py|sh|ps1|yml|yaml))\b")


def changelog_bullet(version: str, i: dict, path: Path = CHANGELOG) -> str:
    """The bullet of the CHANGELOG section `version` that credits an entry (links its comment, or its issue), on one
    line: what the release changed, so a later run can tell whether it exercised the fix (GitHub #337)."""
    try:
        text = path.read_text()
    except OSError:
        return ""
    n = i.get("github_number")
    comments = [c.group(2) for c in map(COMMENT_LINK_RE.search, i.get("github_comments", [])) if c]
    for m in re.finditer(r"^## (\d+\.\d+\.\d+)\b.*?(?=^## |\Z)", text, re.M | re.S):
        if m.group(1) != version:
            continue
        for b in re.split(r"\n(?=- )", m.group(0)):
            if not b.startswith("- "):
                continue
            mine = any(f"/issues/{n}#issuecomment-{c}" in b for c in comments)
            if mine or re.search(rf"/issues/{n}\b(?!#)", COMMENT_WHOLE_RE.sub("", b)):
                b = re.sub(r"\s*\(\[#\d+\]\([^)]*\)(,\s*\[#\d+\]\([^)]*\))*\)", "", squash(b[2:]))
                return b.replace("**", "").replace("-->", "->").strip()
    return ""


def exercise_names(text: str, title: str = "") -> list[str]:
    """Scripts and playbooks a CHANGELOG bullet names in backticks (`patch-windows.yml --check` → patch-windows.yml),
    then those the entry's title names."""
    names = EXERCISE_RE.findall(text or "") + BARE_NAME_RE.findall(title or "")
    return list(dict.fromkeys(n for n in names
                              if not re.search(r"(^|/)(group|host)_vars/", n)))   # settings, not a flow to run


# the note `fixed --apply` leaves on an entry it resolves ("fixed in homelab-manager X (#N)."), or the one a posted
# "works" result leaves ("…; a test run confirmed it: URL"): release, issue number, URL of the result
FIXED_NOTE_RE = re.compile(r"\*\*Resolution \(\d{4}-\d{2}-\d{2}\):\*\* fixed in homelab-manager (\d+\.\d+\.\d+|\?) "
                           r"\(#(\d+)\)(?:\.|; a test run confirmed it: (\S+))")


def fixed_note(i: dict) -> tuple[str | None, str | None] | None:
    """(release, URL of the posted test result or None) from an entry's last resolution note (`compact` keeps the
    notes); None when that note is not one `fixed --apply` or `tested --ok` wrote for the entry's issue."""
    notes = [p for p in paragraphs(i.get("body") or "") if RESOLUTION_RE.match(p)]
    m = FIXED_NOTE_RE.fullmatch(notes[-1]) if notes else None
    if not m or i.get("github_number") != int(m.group(2)):
        return None
    return (None if m.group(1) == "?" else m.group(1)), m.group(3)


def resolved_untested(items) -> list[tuple[dict, str]]:
    """[(entry, release)]: entries `fixed --apply` resolved as fixed in the installed release (their last
    resolution note says so), maybe before the maintainer asked for a test with status:needs-testing (GitHub #338).
    Older resolutions stay: a long-open issue doesn't pull back an entry an earlier release fixed."""
    have = vtuple(plugin_info().get("version", ""))
    out = []
    for i in items:
        release, result = (fixed_note(i) if i["status"] == "resolved" else None) or (None, None)
        if release and not result and have != (0, 0, 0) and vtuple(release) == have:
            out.append((i, release))
    return out


def resolved_tested(items) -> list[tuple[dict, str | None, str]]:
    """[(entry, release, URL of the result)]: entries a posted "works" result resolved, whatever release fixed them.
    Their issue may still wait for a test of what that run left out (GitHub #370)."""
    return [(i, *note) for i in items if i["status"] == "resolved" and (note := fixed_note(i)) and note[1]]


def needs_testing(items, cfg) -> set[int]:
    """Numbers of the entries' GitHub issues that are open and labelled status:needs-testing (state only)."""
    nums = {i["github_number"] for i in items if i["status"] != "resolved" and i.get("github_number")}
    nums |= {i["github_number"] for i, *_ in resolved_untested(items) + resolved_tested(items)}
    if not nums:
        return set()
    r = gh(["issue", "list", "--repo", plugin_repo(), "--state", "open", "--label", NEEDS_TESTING, "--limit", "1000",
            "--json", "number,state,labels"], cfg)
    if r.returncode != 0:
        raise SystemExit("gh issue list failed: " + ((r.stderr or r.stdout).strip()[:300] or f"exit {r.returncode}"))
    return {g["number"] for g in json.loads(r.stdout or "[]") if g.get("number") in nums   # checked, not assumed
            and str(g.get("state") or "").upper() == "OPEN"
            and NEEDS_TESTING in {str(l.get("name")) for l in g.get("labels") or [] if isinstance(l, dict)}}


def cmd_fixed(a, cfg):
    path = issues_path(cfg)
    items = load(path)
    fixed = fixed_by_release(items)
    have = plugin_info().get("version", "?")
    newer, closed, to_test, more_tests = [], {}, [], []
    if not a.github:   # only GitHub knows whether a testing entry's issue closed: leave them
        fixed = [(i, v) for i, v in fixed if i["status"] != "testing"]
    if a.github:   # GitHub #317: a release the closed issue links fixed entries the CHANGELOG doesn't credit
        closed = closed_on_github(items, cfg)
        # GitHub #337: a fix the maintainer wants tried (open, status:needs-testing) waits for a run that exercises
        # it; an entry already testing stays so while its issue is open
        label = needs_testing(items, cfg)
        to_test = [(i, v) for i, v in fixed if i.get("github_number") in label
                   or (i["status"] == "testing" and i.get("github_number") not in closed)]
        fixed = [f for f in fixed if f not in to_test]
        # GitHub #338: resolved by an earlier `fixed --apply`, before the label came: back to testing
        to_test += [(i, v) for i, v in resolved_untested(items) if i["github_number"] in label]
        # GitHub #370: a "works" result was posted, the issue still has the label. Listed only: it also stays open
        # until the maintainer has read the result, and `testing` would ask for the same test again
        more_tests = [t for t in resolved_tested(items) if t[0]["github_number"] in label]
        ids = {i["id"] for i, _ in fixed + to_test}
        links: dict[int, list[str]] = {}
        for i in items:
            n = i.get("github_number")
            if i["status"] == "resolved" or i["id"] in ids or closed.get(n) != "COMPLETED":
                continue
            if n not in links:   # every maintainer comment: a later "Verified" one mustn't hide the link
                links[n] = [v for body in maintainer_comments(n, cfg) for v in RELEASE_LINK_RE.findall(body)]
            v = released_on_github(i, links[n], have)
            if v:
                fixed.append((i, v))
            else:
                newer.append(i)
    for i, v in fixed:
        print(f"{i['id']}  #{i['github_number']} fixed in {v}  {i['title']}")
    if not fixed and not to_test and not more_tests:
        print(not_fixed_message(items, have))
    if to_test:
        print("\nFixed, but the maintainer asks for a test (open, status:needs-testing) — "
              + ("marked" if a.apply else "--apply marks them") + " `testing`, not resolved:")
    for i, v in to_test:
        if i["status"] != "testing":
            bullet = changelog_bullet(v, i)
            i["testing"] = {"release": v, "since": today(), "changelog": bullet,
                            "exercise": exercise_names(bullet, i["title"])}
        how = {"testing": "already testing", "resolved": "testing (was resolved)"}.get(i["status"], "testing")
        print(f"{i['id']}  #{i['github_number']} {how}  {i['title']}\n    {testing_line(i)}")
    if more_tests:
        print("\nResolved here, but the issue still waits for a test (open, status:needs-testing). A \"works\" result "
              "was posted, so --apply leaves them resolved; when a run exercises what that one left out, draft a "
              "further result:")
    for i, v, url in more_tests:
        print(f"{i['id']}  #{i['github_number']} resolved (fixed in {v or '?'})  {i['title']}\n    last result: {url}\n"
              f"    issues.py tested {i['id']} --ok|--failed --note \"what ran, what it showed\"")
    if a.github:
        ids = {i["id"] for i, _ in fixed + to_test}
        open_ = [i for i in items if i["status"] != "resolved" and i["id"] not in ids]
        for i in newer:
            print(f"{i['id']}  #{i['github_number']} closed as completed on GitHub, not in {have}'s changelog "
                  f"— in a newer release? (update the plugin)  {i['title']}")
        declined = [i for i in open_ if closed.get(i.get("github_number")) in NOT_DONE]
        if declined:
            print("\nClosed on GitHub without a fix — not resolved by --apply; decide each one "
                  "(resolve it, or keep it open as a local note):")
        for i in declined:
            n = i["github_number"]
            how = NOT_DONE[closed[n]]
            more = follow_ups(n, cfg)
            refs = f"; follow-ups: {', '.join(f'#{x}' for x in more)}" if more else ""
            print(f"{i['id']}  #{n} closed as {how}{refs}  {i['title']}")
            print(f"  issues.py resolve {i['id']} --note \"#{n} closed as {how} on GitHub{refs}\"")
    new_tests = [i for i, _ in to_test if i["status"] != "testing"]
    if (fixed or new_tests) and a.apply:
        for i, v in fixed:
            i["status"], i["resolved"] = "resolved", today()
            i.pop("testing", None)
            i["body"] = (i["body"] + f"\n\n**Resolution ({today()}):** fixed in homelab-manager {v} "
                         f"(#{i['github_number']}).").strip()
        for i in new_tests:
            i["status"] = "testing"
            i.pop("resolved", None)   # an earlier resolution note (#338) stays in the body
        save(path, items)
        print(", ".join(([f"Resolved {len(fixed)} entr{'y' if len(fixed) == 1 else 'ies'}"] if fixed else [])
                        + ([f"{len(new_tests)} marked testing"] if new_tests else [])) + ".")
        if new_tests:
            print("When a run exercises one, draft the result: `issues.py tested ID --ok|--failed --note …`.")
    elif fixed or new_tests:
        print("Run with --apply to mark them " + " / ".join((["resolved"] if fixed else [])
                                                             + (["testing"] if new_tests else [])) + ".")
    if fixed and not a.github:
        print("Without --github nothing tells which of them wait for a test on GitHub (status:needs-testing): "
              "`fixed --github --apply` marks those `testing` instead of resolving them.")
    hint = compact_hint(items) if a.apply else None   # GitHub issue #116: the step after an update runs fixed --apply
    if hint:
        print(hint)
    return 0


def cmd_show(a, cfg):
    i = find(load(issues_path(cfg)), a.id)
    print(json.dumps({k: v for k, v in i.items() if k != "body"}, indent=2))
    print("\n" + (i["body"] or "(no details)"))
    if any(STUB_RE.match(p) for p in paragraphs(i["body"])):
        print(f"\nFull details: {SKILL_ARCHIVE} (heading {i['id']})"
              + (f", GitHub {i['github_url']}" if i.get("github_url") else ""))
    if i["status"] == "testing":
        t = i.get("testing") or {}
        print(f"\nTesting: {testing_line(i)}"
              + (f"\n  CHANGELOG {t.get('release')}: {t['changelog']}" if t.get("changelog") else "")
              + f"\n  After a run that exercised it: issues.py tested {i['id']} --ok|--failed --note \"what ran, what "
                "it showed\" --host \"kind of host\" [--untested \"what the run did not cover\"]")
    return 0


# ---- results of a test run for a fix the maintainer asked to try (GitHub #337) ----

def issue_state(num: int, cfg) -> tuple[str | None, bool]:
    """(OPEN / CLOSED, labelled status:needs-testing) of a GitHub issue; (None, False) when gh can't tell."""
    r = gh(["issue", "view", str(num), "--repo", plugin_repo(), "--json", "state,labels"], cfg)
    if r.returncode != 0:
        return None, False
    try:
        g = json.loads(r.stdout or "{}")
        return (str(g.get("state") or "").upper() or None,
                NEEDS_TESTING in {str(l.get("name")) for l in g.get("labels") or [] if isinstance(l, dict)})
    except (ValueError, AttributeError):
        return None, False


def fix_release(i: dict) -> str | None:
    """The release whose fix a test result is about: the one a `testing` entry waits for, else the one the last
    resolution note names."""
    return (i.get("testing") or {}).get("release") or (fixed_note(i) or (None,))[0]


def tested_text(i: dict, a, cfg, state: str | None) -> str:
    """The result comment, sanitised as `report` sanitises: a "Seen again" comment report on a closed issue for a
    failure (GitHub #280), a test result on an open one."""
    release = fix_release(i)
    have = plugin_info().get("version", "?")
    ok = bool(a.ok)
    ev = Path(a.evidence_file).read_text().strip() if a.evidence_file else ""
    rows = [f"- **Result:** {'works' if ok else 'fails'}",
            f"- **What ran:** {a.note.strip()}",
            f"- **Host:** {(a.host or '').strip() or '_not stated_'}",
            f"- **Not exercised:** {(a.untested or '').strip() or '_not stated_'}"]
    if state == "CLOSED" and not ok:
        head = f"**Seen again {today()}** with homelab-manager {have}, testing the fix from {release or '?'}"
    else:
        head = (f"**Test result: {'works' if ok else 'fails'}** with homelab-manager {have}"
                + (f" (fix from {release})" if release else ""))
    text = head + "\n\n" + "\n".join(rows) + (f"\n\n### Evidence\n```\n{ev}\n```" if ev else "")
    text += (f"\n\n---\n_Posted with `issues.py tested` (local {i['id']}); host-specific details were redacted._")
    return sanitize(text, cfg)


def cmd_tested(a, cfg):
    if hmlib.get(cfg, "issues.report") is False:
        print("Reporting is off (issues.report: false in homelab.yaml).", file=sys.stderr)
        return 4
    cfg["_keep"] = a.keep
    path = issues_path(cfg)
    items = load(path)
    i = find(items, a.id)
    if not i.get("github_number"):
        print(f"Not posted — {i['id']} has no GitHub issue to post a test result to.", file=sys.stderr)
        return 2
    if i["status"] not in ("testing", "resolved"):
        print(f"Not posted — {i['id']} is {i['status']}, not testing: only an entry `issues.py fixed --github "
              "--apply` marked testing, or a resolved one whose issue still waits for a test, takes a test result.",
              file=sys.stderr)
        return 2
    n = i["github_number"]
    state, labelled = issue_state(n, cfg)
    if i["status"] == "resolved":   # GitHub #370: a further result, only while the maintainer still asks for one
        why = (f"gh can't tell whether #{n} still waits for a test (gh auth status?)" if state is None
               else f"#{n} is {state.lower()} on GitHub" if state != "OPEN"
               else f"#{n} is open but not labelled {NEEDS_TESTING}" if not labelled else None)
        if why:
            print(f"Not posted — {i['id']} is resolved and {why}: a resolved entry takes a further test result only "
                  f"while its issue is open with {NEEDS_TESTING}.", file=sys.stderr)
            return 1 if state is None else 2
    if state is None:
        if a.post:
            print(f"gh can't read #{n}: nothing posted (gh auth status?).", file=sys.stderr)
            return 1
        print(f"warning: gh can't read #{n} — previewed as if it were open (gh auth status?)", file=sys.stderr)
    text = tested_text(i, a, cfg, state)
    seen_again = state == "CLOSED" and not a.ok
    print(f"{i['id']}  {'SEEN AGAIN on closed' if seen_again else 'TEST RESULT on'} #{n} ({plugin_repo()}, public)  "
          f"{i['title']}\n  comment:\n" + indent(text) + "\n\n" + redactor(cfg).summary())
    stop = 0
    left = leftovers(text, a.keep)
    if left:
        print("\nPossibly site-specific, not redacted (a host name with a domain, a token): " + ", ".join(left)
              + "\nRephrase the note, or --keep VALUE for one that is generic"
              + ("." if not a.post else "; --force posts anyway, only after the user checked them."), file=sys.stderr)
        stop = 0 if a.force or not a.post else 6   # as `report`: a preview only lists them
    foreign = hmlib.english_problems("\n".join(x for x in (a.note, a.host, a.untested) if x))
    if foreign:
        print("\nNot English: " + "; ".join(foreign) + "\n" + ENGLISH_HINT, file=sys.stderr)
        stop = 5
    if not a.post:
        print("\nNot posted. Show this to the user; only on their yes re-run with --post (the repository is public, "
              "a comment can't really be taken back).")
        return stop
    if stop:
        print("Not posted — fix the text as said above and run it again.", file=sys.stderr)
        return stop
    r = gh(["issue", "comment", str(n), "--repo", plugin_repo(), "--body-file", "-"], cfg, input=text)
    if r.returncode != 0:
        print(f"Not posted: {(r.stderr or r.stdout).strip()[:300]}", file=sys.stderr)
        return 1
    url = next((w for w in (r.stdout or "").split() if COMMENT_LINK_RE.search(w)), None) or i.get("github_url")
    release = fix_release(i)
    i["reported_at"] = now_iso()
    if a.ok:
        again = i["status"] == "resolved"   # a further result: the entry keeps its date
        if not again:
            i["status"], i["resolved"] = "resolved", today()
        i.pop("testing", None)
        i["body"] = (i["body"] + f"\n\n**Resolution ({today()}):** fixed in homelab-manager {release or '?'} "
                     f"(#{n}); a test run confirmed it: {url}").strip()
        print(f"{i['id']} → commented on #{n} {url}; {'stays ' if again else ''}resolved.")
    else:   # still broken with the fix: open again, and the release that claimed it never credits it again
        i["status"] = "reported"
        i.pop("testing", None)
        i.pop("resolved", None)
        i["last_seen"], i["last_seen_version"] = today(), plugin_info().get("version", "")
        # a comment report, as #280 records them (not on a legacy entry's own issue: it would lose its plain links)
        if COMMENT_LINK_RE.search(url or "") and (seen_again or i.get("github_comments") or i.get("github_opened")):
            i["github_comments"] = list(dict.fromkeys(i.get("github_comments", []) + [url]))
        i["body"] = (i["body"] + f"\n\n**Test failed ({today()}):** with the fix from {release or '?'}: "
                     f"{a.note.strip()} ({url})").strip()
        print(f"{i['id']} → commented on #{n} {url}; kept open with the evidence.")
    save(path, items)
    return 0


def issue_title(i, cfg) -> str:
    return sanitize(f"[{i['kind']}] {i['title']}", cfg)


def issue_body(i, cfg) -> str:
    return (sanitize(i["body"] or "_No details._", cfg) + "\n\n---\n"
            f"_Reported with `issues.py` of homelab-manager {i.get('plugin_version') or '?'} "
            f"(local {i['id']}); host-specific details were redacted._"
            + (f"\n<!-- hm-key: {i['key']} -->" if i.get("key") else ""))


def update_note(i, cfg, posted: str | None = None) -> str:
    """The comment on an issue the entry was reported to. With `posted` (the issue's body and comments as GitHub
    has them), only what is new: per section, the paragraphs, list items and code blocks not already there; without
    it (gh couldn't read the issue), the whole body."""
    head = f"**Seen again {seen_at(i)[:10]}** with homelab-manager {plugin_info().get('version', '?')}\n\n"
    body = sanitize(i["body"] or "", cfg)
    if posted is None or not body.strip():
        return head + (body or "_No new details._")
    have = squash(posted)
    parts = []
    for name, text in sections(body).items():
        new = [b for b in blocks(text) if squash(b) not in have]
        if new:
            parts.append((f"### {name}\n" if name else "") + "\n\n".join(new))
    return head + ("\n\n".join(parts) if parts else "_No new details since the last report._")


def squash(text: str) -> str:
    return " ".join(text.split())


def blocks(text: str) -> list[str]:
    """A section's paragraphs, top-level list items (with their indented lines) and ``` blocks, in order."""
    out, cur, fence = [], [], False

    def flush():
        if cur:
            out.append("\n".join(cur))
            cur.clear()
    for line in text.splitlines():
        if fence:
            cur.append(line)
            if line.strip().startswith("```"):
                fence = False
                flush()
        elif line.strip().startswith("```"):
            flush()
            cur.append(line)
            fence = True
        elif not line.strip():
            flush()
        else:
            if re.match(r"([-*+]|\d+[.)])\s", line):
                flush()
            cur.append(line)
    flush()
    return out


def posted_text(repo: str, number, cfg) -> str | None:
    """An issue's body and comments, to leave out of an update what is already there; None when gh can't read it."""
    r = gh(["issue", "view", str(number), "--repo", repo, "--json", "body,comments"], cfg)
    if r.returncode != 0:
        return None
    try:
        d = json.loads(r.stdout or "{}")
    except ValueError:
        return None
    return "\n\n".join([str(d.get("body") or "")] + [str(c.get("body") or "") for c in d.get("comments") or []])


GH_TIMEOUT = 60


def gh(args, cfg, **kw):
    """Run gh; a call that hangs (network, an auth prompt) ends after GH_TIMEOUT s as a failed call (exit 124)."""
    kw.setdefault("timeout", GH_TIMEOUT)
    try:
        return subprocess.run([GH, *args], cwd=cfg["_root"], capture_output=True, text=True, **kw)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([GH, *args], 124, "", f"gh {' '.join(args[:2])} did not answer in "
                                                                 f"{kw['timeout']} s (network or GitHub down?)")


def labels_to_use(i, repo, cfg) -> list[str]:
    """Only people with triage rights can label issues; others get the maintainer's triage instead."""
    r = gh(["repo", "view", repo, "--json", "viewerPermission", "-q", ".viewerPermission"], cfg)
    if r.returncode != 0 or r.stdout.strip() not in TRIAGE:
        return []
    r = gh(["label", "list", "--repo", repo, "--limit", "1000", "--json", "name"], cfg)
    try:
        have = {l["name"] for l in json.loads(r.stdout or "[]")} if r.returncode == 0 else set()
    except ValueError:
        have = set()
    wanted = ("enhancement", f"kind:{i['kind']}") if is_idea(i.get("kind", "")) else ("skill-report", f"kind:{i['kind']}")
    return [l for l in wanted if l in have]


def create_issue(i, repo, cfg, title: str, body: str) -> str | None:
    """gh issue create with the already sanitised title and body; on success record the URL on the item and
    return None, else an error."""
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as f:
        f.write(body)
    labels = labels_to_use(i, repo, cfg)
    try:
        r = gh(["issue", "create", "--repo", repo, "--title", title, "--body-file", f.name]
               + (["--label", ",".join(labels)] if labels else []), cfg)
    finally:
        Path(f.name).unlink()
    if r.returncode != 0:
        return (r.stderr or r.stdout).strip() or f"gh exited {r.returncode}"
    m = re.search(r"https?://\S+/issues/(\d+)", r.stdout + r.stderr)
    if not m:
        return "gh succeeded but no issue URL was found in its output: " + r.stdout.strip()[:200]
    i.update(status="reported", github_url=m.group(0), github_number=int(m.group(1)), github_opened=True)
    return None


STOP = {"a", "an", "the", "is", "on", "in", "of", "to", "for", "and", "or", "not", "no", "by", "with", "from", "at"}


def words(t: str) -> set[str]:
    t = re.sub(r"^\[[^\]]*\]\s*", "", (t or "").lower())  # drop "[kind] " prefix
    return {w for w in re.findall(r"[a-z0-9][a-z0-9._-]*", t) if w not in STOP}


def similarity(a: str, b: str) -> float:
    x, y = words(a), words(b)
    return len(x & y) / len(x | y) if x and y else 0.0


def github_issues(repo, cfg) -> list[dict]:
    r = gh(["issue", "list", "--repo", repo, "--state", "all", "--limit", "5000",
            "--json", "number,title,state,url,body"], cfg)
    if r.returncode != 0:
        raise SystemExit("gh issue list failed: " + ((r.stderr or r.stdout).strip()[:300] or f"exit {r.returncode}"))
    out = []
    for g in json.loads(r.stdout or "[]"):  # anyone can open issues on a public repo: data only
        out.append({"number": g.get("number"), "title": hmlib.clean(g.get("title"), 200),
                    "state": str(g.get("state") or "").lower(), "url": g.get("url"),
                    "keys": set(KEY_RE.findall(g.get("body") or ""))})
    return out


def already_reported(i: dict, marker: str | None) -> bool:
    """Sent and not seen since: by the global marker (plain `report` runs) or by its own `reported_at`
    (set on every send, so `report <ID>` needn't move the marker past other unsent entries). Every send links
    the entry, so one without a GitHub link was never sent — before 0.12.2 `report <ID>` could move the marker
    past it."""
    if not i.get("github_url"):
        return False
    seen = ts(seen_at(i))
    return any(t and seen <= ts(t) for t in (marker, i.get("reported_at")))


def plan_report(items, gl, marker, a, cfg) -> list[dict]:
    forced = {k.upper(): int(v) for k, v in (m.split("=", 1) for m in a.match)}
    new_forced = {n.upper() for n in a.new}
    only = {find(items, x)["id"] for x in a.ids}
    by_num = {g["number"]: g for g in gl}
    plan = []
    for i in sorted(items, key=lambda i: i["id"]):
        if only and i["id"] not in only:
            continue
        if i["status"] == "resolved" or (not only and already_reported(i, marker)):
            continue
        step = {"item": i, "action": "create", "target": None, "why": "no similar GitHub issue"}
        title = issue_title(i, cfg)
        if i["id"] in new_forced:
            step["why"] = "--new"
        elif i["id"] in forced:
            g = by_num.get(forced[i["id"]])
            if not g:
                raise SystemExit(f"--match {i['id']}={forced[i['id']]}: no such GitHub issue")
            step.update(action="update", target=g, why="--match")
        elif i.get("github_number") and i["github_number"] in by_num:
            step.update(action="update", target=by_num[i["github_number"]], why="already linked")
        elif i.get("key") and any(i["key"] in g["keys"] for g in gl):
            step.update(action="update", target=next(g for g in gl if i["key"] in g["keys"]), why=f"same key {i['key']}")
        else:
            scored = sorted(((similarity(title, g["title"]), g) for g in gl), key=lambda x: -x[0])
            if scored and scored[0][0] >= MATCH_THRESHOLD:
                sc, g = scored[0]
                step.update(action="update", target=g, why=f"similar title ({sc:.0%})")
            step["near"] = [(round(sc, 2), g) for sc, g in scored[:3] if sc > 0.2]
        plan.append(step)
    return plan


def indent(text: str) -> str:
    return "\n".join("    " + l if l else "" for l in text.splitlines())


def cmd_report(a, cfg):
    if hmlib.get(cfg, "issues.report") is False:
        print("Reporting is off (issues.report: false in homelab.yaml).", file=sys.stderr)
        return 4
    cfg["_keep"] = a.keep
    path = issues_path(cfg)
    items = load(path)
    marker = read_marker(path)
    started = now_iso()
    repo = plugin_repo()
    try:
        gl = github_issues(repo, cfg)
    except SystemExit as e:
        if not a.dry_run:
            raise
        print(f"warning: {e} — existing issues not checked (gh auth status?)", file=sys.stderr)
        gl = []
    plan = plan_report(items, gl, marker, a, cfg)
    foreign = {st["item"]["id"]: not_english(st["item"]["title"], st["item"]["body"]) for st in plan}
    foreign = {k: v for k, v in foreign.items() if v}
    planned = {st["item"]["id"] for st in plan}
    cut = {i["id"]: c for i in items if i["status"] != "resolved" and (c := cut_text(i))}
    print(f"Target: {repo} (public) — reported through: {marker or 'never'} — "
          f"{len(plan)} issue(s) to report, {len(gl)} GitHub issue(s) checked")
    for st in plan:  # render (and so redact) every text now, in both modes: the summary below counts what is
        i, g = st["item"], st["target"]  # sent, and the send loop sends exactly this text (GitHub issue #126)
        if st["action"] == "update":
            st["text"] = update_note(i, cfg, posted_text(repo, g["number"], cfg))
            print(f"\n{i['id']}  UPDATE #{g['number']} ({g['state']}) \"{g['title']}\"  — {st['why']}"
                  + ("  [closed on GitHub: comment only, not reopened]" if g["state"] == "closed" else ""))
            if a.dry_run:
                print("  comment:\n" + indent(st["text"]))
        else:
            st["title"], st["text"] = issue_title(i, cfg), issue_body(i, cfg)
            print(f"\n{i['id']}  CREATE \"{st['title']}\"  — {st['why']}")
            for sc, n in st.get("near", []):
                print(f"    near: #{n['number']} ({sc:.0%}) \"{n['title']}\"")
            if a.dry_run:
                print("  body:\n" + indent(st["text"]))
    left = {}
    for st in plan:
        found = leftovers(st.get("title", "") + "\n" + st["text"], a.keep)
        if found:
            left[st["item"]["id"]] = found
    if plan:
        print("\n" + redactor(cfg).summary())
        if a.dry_run and redactor(cfg).details():
            print(redactor(cfg).details())
    if left:
        print("\nPossibly site-specific, not redacted (a host name with a domain, a token):\n"
              + "\n".join(f"  {k}: " + ", ".join(v) for k, v in left.items())
              + "\nEdit them out of skill_issues.md and re-run, or re-run with --keep VALUE for one that is generic"
              + ("." if a.dry_run else "; --force sends anyway, only after the user checked them."), file=sys.stderr)
        if not a.dry_run and not a.force:
            print("Nothing sent.", file=sys.stderr)
            return 6
    hint = fixed_hint(items)
    if hint and a.dry_run:
        print("\n" + hint)
    if foreign:
        print("\nNot English — fix these in skill_issues.md (or issues.py add with the same --key) before reporting:\n"
              + "\n".join(f"  {k}: " + "; ".join(v) for k, v in foreign.items()) + "\n" + ENGLISH_HINT, file=sys.stderr)
        if not a.dry_run:
            print("Nothing sent.", file=sys.stderr)
            return 5
    if cut:
        sending = [k for k in cut if k in planned]
        print("\nText cut by an older issues.py" + (" (not sent until fixed)" if sending else "") + ":\n"
              + "\n".join(f"  {k}: " + "; ".join(v) + ("" if k in planned else " (already reported: re-adding it "
                                                         "sends the full text as an update)") for k, v in cut.items())
              + "\n" + CUT_HINT, file=sys.stderr)
        if sending and not a.dry_run:
            print("Nothing sent.", file=sys.stderr)
            return 5
    if a.dry_run:
        print("\nDry run — nothing sent. Read the text above: anything still site-specific? Edit the issue in "
              "skill_issues.md and re-run. Override matches with --match ID=NUMBER or --new ID.")
        return 5 if foreign or any(k in planned for k in cut) else 0
    failed = []
    for st in plan:
        i, g = st["item"], st["target"]
        if st["action"] == "update":
            r = gh(["issue", "comment", str(g["number"]), "--repo", repo, "--body-file", "-"], cfg, input=st["text"])
            if r.returncode != 0:
                failed.append(f"{i['id']}: {(r.stderr or r.stdout).strip()[:200]}")
                continue
            if not i.get("github_url"):
                i.update(status="reported", github_url=g["url"], github_number=g["number"])
            # the comment's URL: a release that fixes this report links it, so another release's fix on the same
            # issue isn't taken for this one's (GitHub #280)
            url = next((w for w in (r.stdout or "").split() if COMMENT_LINK_RE.search(w)), None)
            if url and g["number"] == i.get("github_number"):
                i["github_comments"] = list(dict.fromkeys(i.get("github_comments", []) + [url]))
            i["reported_at"] = started
            print(f"{i['id']} → commented on #{g['number']} {url or g['url']}")
        else:
            err = create_issue(i, repo, cfg, st["title"], st["text"])
            if err:
                failed.append(f"{i['id']}: {err[:200]}")
                continue
            i["reported_at"] = started
            print(f"{i['id']} → created {i['github_url']}")
    if failed:
        save(path, items)  # keep links that did succeed; marker unchanged so failures are retried
        print("Failed (marker not moved, re-run to retry):\n  " + "\n  ".join(failed), file=sys.stderr)
        return 1
    if a.ids:  # only some entries: the others added before now are still unsent, so the marker stays
        save(path, items)
        print("Marker unchanged (limited to " + ", ".join(st["item"]["id"] for st in plan) + ")")
        return 0
    save(path, items, started)
    print(f"Marker set: reported through {started}")
    return 0


def cmd_status(a, cfg, status):
    path = issues_path(cfg)
    items = load(path)
    i = find(items, a.id)
    i["status"] = status if status != "open" or not i.get("github_url") else "reported"
    if status == "resolved":
        i["resolved"] = today()
        if a.note:
            i["body"] = (i["body"] + f"\n\n**Resolution ({today()}):** {a.note}").strip()
    else:
        i.pop("resolved", None)
    save(path, items)
    print(f"{i['id']} → {i['status']}")
    return 0


# ---- compacting resolved entries (GitHub issue #116) ----

def paragraphs(body: str) -> list[str]:
    return [p.strip() for p in re.split(r"\n\s*\n", body or "") if p.strip()]


def details(i: dict) -> str:
    """The body without what a stub keeps: resolution notes and the archive pointer."""
    return "\n\n".join(p for p in paragraphs(i["body"]) if not RESOLUTION_RE.match(p) and not STUB_RE.match(p))


def kib(n: int) -> str:
    return f"{n / 1024:.0f} KB" if n >= 1024 else f"{n} bytes"


def compactable(items, days: int) -> list[dict]:
    """Resolved entries whose details are still in the file, resolved at least `days` days ago."""
    limit = dt.date.today() - dt.timedelta(days=days)
    out = []
    for i in items:
        if i["status"] != "resolved" or not details(i):
            continue
        try:
            when = dt.date.fromisoformat(str(i.get("resolved") or i.get("found") or "")[:10])
        except ValueError:
            when = dt.date.min
        if when <= limit:
            out.append(i)
    return out


def compact_hint(items) -> str | None:
    size = sum(len(details(i).encode()) for i in items if i["status"] == "resolved")
    if size < COMPACT_HINT_BYTES:
        return None
    return (f"Resolved entries hold {kib(size)} of details: `issues.py compact` lists them (--older-than DAYS: "
            f"only those resolved that long ago), --apply moves their details to {SKILL_ARCHIVE}.")


def stub(i: dict) -> str:
    """Resolution notes and a pointer; the status line above it keeps the GitHub link."""
    keep = [p for p in paragraphs(i["body"]) if RESOLUTION_RE.match(p)]
    return "\n\n".join(keep + [f"_Details archived in `{SKILL_ARCHIVE}`._"])


def render_compacted(i: dict) -> str:
    gh_link = f" · [GitHub #{i['github_number']}]({i['github_url']})" if i.get("github_url") else ""
    return (f"## {i['id']} — {i['title']}\n"
            f"- Kind: {i.get('kind', '?')} · Found: {i.get('found', '?')} · Resolved: {i.get('resolved', '?')}"
            f"{gh_link}\n\n{details(i)}\n")


def cmd_compact(a, cfg):
    path = issues_path(cfg)
    items = load(path)
    sel = compactable(items, a.older_than)
    if not sel:
        print("Nothing to compact: no resolved entry" + (f" from {a.older_than}+ days ago" if a.older_than else "")
              + f" still has its details in {path.name}.")
        return 0
    size = sum(len(details(i).encode()) for i in sel)
    for i in sel:
        print(f"{i['id']}  resolved {i.get('resolved') or '?'}  {kib(len(details(i).encode())):>10}  {i['title']}")
    if not a.apply:
        print(f"\nRun with --apply to move {kib(size)} of details of {len(sel)} entr{'y' if len(sel) == 1 else 'ies'} "
              f"to {SKILL_ARCHIVE}; each keeps its heading, metadata and status line (IDs are never reused).")
        return 0
    before = path.stat().st_size
    archive = Path(cfg["_root"]) / SKILL_ARCHIVE
    archive.parent.mkdir(parents=True, exist_ok=True)
    head = "" if archive.exists() else (
        f"# Archived details of skill issues\n\nThe full text of resolved entries of {path.name}, moved here by "
        f"`issues.py compact`; each entry stays there as a stub with its ID, status and GitHub link. Kept for "
        "reference only.\n\n")
    with archive.open("a") as f:   # written before the stubs, so nothing is lost if this fails
        f.write(head + f"_Archived {today()}._\n\n" + "\n".join(render_compacted(i) for i in sel) + "\n")
    for i in sel:
        i["body"] = stub(i)
    save(path, items)
    print(f"Moved the details of {len(sel)} entr{'y' if len(sel) == 1 else 'ies'} to {SKILL_ARCHIVE}; "
          f"{path.name}: {kib(before)} → {kib(path.stat().st_size)}. Commit both files.")
    return 0


# ---- migration from the homelab-issue tracker (before 0.6.0) ----

def render_archived(i: dict) -> str:
    gh_link = f" · [GitHub #{i['github_number']}]({i['github_url']})" if i.get("github_url") else ""
    return (f"## {i['id']} — {i['title']}\n"
            f"- Severity: {i.get('severity', '?')} · Area: {i.get('area', '?')} · Found: {i.get('found', '?')}"
            f" · Status: {i.get('status', '?')}{gh_link}\n\n{i['body'].strip() or '_No details._'}\n")


def migrate(root: Path, dry_run: bool) -> list[str]:
    """Homelab problems are no longer tracked: move old entries to docs/issues-archive.md; refresh an outdated header."""
    try:
        cfg = hmlib.load_config(root)
        path = issues_path(cfg)
    except hmlib.ConfigError:
        path = Path(root) / (LEGACY_FILE if (Path(root) / LEGACY_FILE).exists() else FILE)
    if not path.exists():
        return []
    items = load(path)
    old = [i for i in items if "kind" not in i]
    text = path.read_text()
    pre_06 = OLD_HEADER_MARK in text
    rel = path.relative_to(root).as_posix()
    # The reported-through marker is data, not header: keep it. Before 0.6.0 it was for the homelab's own
    # repo, so it goes then. 0.9.0 dropped it on the header refresh: recover it from git history.
    marker = None if pre_06 or old else read_marker(path)
    lost = None if pre_06 or old or marker else marker_from_git(root, rel)
    if not old and not pre_06 and HEADER.strip() in text and not lost:
        return []
    if not old and not pre_06 and HEADER.strip() in text:
        msgs = [f"{rel}: restore the reported-through marker ({lost}) lost by the 0.9.0 header refresh"]
    else:
        msgs = ([f"move {len(old)} homelab issue(s) from {rel} to {ARCHIVE} (homelab problems aren't tracked any more)"]
                if old else []) + [f"{rel}: new header — it now tracks problems with the skill itself" if pre_06 or old
                                   else f"{rel}: refresh the header (it now also collects ideas to improve the skill)"]
    if dry_run:
        return msgs
    if old:
        archive = Path(root) / ARCHIVE
        archive.parent.mkdir(parents=True, exist_ok=True)
        head = "" if archive.exists() else (
            "# Archived homelab issues\n\nTracked in ISSUES.md until homelab-manager 0.6.0. Homelab problems are now "
            "reported in chat and in `discovery/drift.md` / `docs/security-audit[-<site>].md` instead; this file is "
            "kept for reference only.\n\n")
        with archive.open("a") as f:
            f.write(head + f"_Archived {today()}._\n\n" + "\n".join(render_archived(i) for i in old) + "\n")
    hmlib.atomic_write(path, render([i for i in items if "kind" in i], marker or lost))
    return msgs


def marker_from_git(root: Path, rel: str) -> str | None:
    """Newest reported-through marker the file ever had in git (markers only move forward)."""
    r = subprocess.run(["git", "log", "-G", "reported-through:", "-p", "--format=", "--", rel],
                       cwd=root, capture_output=True, text=True)
    found = [m.group(1) for l in r.stdout.splitlines() if l[:1] in "+-"
             for m in [MARK_RE.match(l[1:].strip())] if m]
    return max(found, key=ts) if found and r.returncode == 0 else None


def cmd_migrate(a, cfg):
    msgs = migrate(Path(cfg["_root"]), a.dry_run)
    print("\n".join(("would " if a.dry_run else "") + m for m in msgs) or "skill_issues.md is already in the current format.")
    return 0


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("add")
    p.add_argument("--title", required=True, help=f"at most {TITLE_MAX} characters: what breaks, where; the details "
                   "go in the body (a longer title is refused)")
    p.add_argument("--kind", choices=KINDS, required=True,
                   help="script: a bundled script failed · guard: hook blocked/allowed wrongly · instructions: "
                        "SKILL.md/references wrong or missing · setup · template: scaffolded files don't work · "
                        "improvement: an existing feature could work better · idea: a missing feature")
    p.add_argument("--key", help="stable dedupe key, e.g. script:drift_report:keyerror-backup_jobs")
    p.add_argument("--body")
    p.add_argument("--body-file")
    p = sp.add_parser("list")
    p.add_argument("--status", choices=STATUSES + ("all",), default="all")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--ideas", action="store_true", help="only improvements and ideas")
    g.add_argument("--problems", action="store_true", help="only problems")
    p = sp.add_parser("fixed")
    p.add_argument("--apply", action="store_true", help="mark them resolved")
    p.add_argument("--github", action="store_true", help="also check which are closed as completed on GitHub")
    p = sp.add_parser("compact", help="move the details of resolved entries to " + SKILL_ARCHIVE)
    p.add_argument("--older-than", type=int, default=COMPACT_DAYS, metavar="DAYS",
                   help=f"only entries resolved at least this many days ago (default {COMPACT_DAYS}; 0 = all)")
    p.add_argument("--apply", action="store_true", help="move them (without it: only list them)")
    p = sp.add_parser("template")
    p.add_argument("--kind", choices=KINDS)
    p = sp.add_parser("migrate")
    p.add_argument("--dry-run", action="store_true")
    p = sp.add_parser("report")
    p.add_argument("ids", nargs="*", help="limit to these issues (ignores and keeps the marker)")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--match", action="append", default=[], metavar="ID=NUMBER",
                   help="comment on this GitHub issue instead of the automatic choice")
    p.add_argument("--new", action="append", default=[], metavar="ID", help="create even if a similar one exists")
    p.add_argument("--keep", action="append", default=[], metavar="WORD",
                   help="don't redact or flag this word, name, address or MAC (a plain word the site also uses as "
                        "a name, a public address or host name); secrets are always removed")
    p.add_argument("--force", action="store_true",
                   help="send although names or tokens that look site-specific are left (after the user checked)")
    p = sp.add_parser("tested", help="the result of a run that exercised the fix of a testing entry (or of a "
                                     "resolved one whose issue still waits for a test), as a comment on its GitHub "
                                     "issue")
    p.add_argument("id")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--ok", action="store_true", help="the fix works: resolve the entry after posting")
    g.add_argument("--failed", action="store_true", help="still fails: keep the entry open with the evidence")
    p.add_argument("--note", required=True, help="what ran (playbook/script, mode) and what it showed")
    p.add_argument("--host", help="kind of host, e.g. \"Debian 13 VM\", \"Windows Server 2022\" (no names)")
    p.add_argument("--untested", help="what the run did not exercise")
    p.add_argument("--evidence-file", help="output that shows it (a failure's log), posted in a code block")
    p.add_argument("--keep", action="append", default=[], metavar="WORD", help="as for report")
    p.add_argument("--force", action="store_true", help="post although names or tokens that look site-specific are "
                                                         "left (after the user checked)")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--dry-run", action="store_true", help="only print the comment (the default)")
    g.add_argument("--post", action="store_true", help="post it — only after the user's yes (public repository)")
    for name in ("show", "resolve", "reopen"):
        p = sp.add_parser(name)
        p.add_argument("id")
        if name == "resolve":
            p.add_argument("--note")
    a = ap.parse_args()
    if a.cmd == "template":
        return cmd_template(a)
    try:
        cfg = hmlib.load_config()
    except hmlib.ConfigError as e:
        print(f"issues: {e}", file=sys.stderr)
        return 3
    return {"add": cmd_add, "list": cmd_list, "fixed": cmd_fixed, "show": cmd_show, "report": cmd_report, "migrate": cmd_migrate,
            "compact": cmd_compact, "tested": cmd_tested,
            "resolve": lambda a, c: cmd_status(a, c, "resolved"),
            "reopen": lambda a, c: cmd_status(a, c, "open")}[a.cmd](a, cfg)


if __name__ == "__main__":
    sys.exit(main())
