"""Configuration management helpers shared by config_plan.py, cm_migrate.py, scheduled_check.py, drift_report.py,
overview.py and security_audit.py (GitHub issue #249). Python 3 stdlib only.

The ownership rules (classes, risky classes, how ansible/ownership.yml resolves for a host) live in one file, the
hm_ownership role's filter plugin in the repo template, which the playbook uses too: this module loads that file, so
the scripts and the playbook never disagree.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path

import hmlib

TEMPLATE = Path(__file__).resolve().parent.parent / "assets" / "repo-template"
_PLUGIN = TEMPLATE / "ansible" / "roles" / "hm_ownership" / "filter_plugins" / "hm_ownership.py"
_spec = importlib.util.spec_from_file_location("hm_ownership_rules", _PLUGIN)
rules = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rules)

CLASSES = rules.CLASSES
RISKY = rules.RISKY
SKILL, NONE = rules.SKILL, rules.NONE
OWNERSHIP = Path("ansible") / "ownership.yml"
COMPLIANCE = Path("discovery") / "compliance.json"
STATE_DIR = Path.home() / ".local" / "state" / "homelab-manager"
STATUSES = ("compliant", "drifted", "error", "unreachable")
BACKUP_MAX_AGE_HOURS = 48   # default config_management.backup_max_age_hours


def ownership_file(root) -> Path:
    return Path(root) / OWNERSHIP


def load_ownership(root) -> dict | None:
    """ansible/ownership.yml as a dict; None when the repo has none. ConfigError when it is not valid YAML."""
    f = ownership_file(root)
    if not f.is_file():
        return None
    r = subprocess.run([hmlib.yq_bin(), "-o=json", ".", str(f)], capture_output=True, text=True,
                       timeout=hmlib.YQ_TIMEOUT)
    if r.returncode != 0:
        raise hmlib.ConfigError(f"{OWNERSHIP} is not valid YAML: {r.stderr.strip()}")
    return json.loads(r.stdout or "{}") or {}


def owners(table: dict | None, host: str, groups) -> dict:
    """resolve() of the filter plugin: {owners, owned, errors}."""
    return rules.resolve(table or {}, host, groups)


def compliance_file(root) -> Path:
    return Path(root) / COMPLIANCE


def load_compliance(root) -> dict:
    try:
        doc = json.loads(compliance_file(root).read_text())
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def state_file(root) -> Path:
    """Where the last package and service snapshot of each host is kept (on this Mac, not in Git: it is large)."""
    key = hashlib.sha256(str(Path(root).resolve()).encode()).hexdigest()[:10]
    return STATE_DIR / f"config-state-{key}.json"


def parse_time(value) -> dt.datetime | None:
    try:
        t = dt.datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def age_text(value, now: dt.datetime | None = None) -> str:
    """'3 h', '2 d', or '?' for an ISO time."""
    t = parse_time(value)
    if not t:
        return "?"
    now = now or dt.datetime.now(dt.timezone.utc)
    hours = max(0.0, (now - t).total_seconds() / 3600)
    return f"{hours:.0f} h" if hours < 48 else f"{hours / 24:.0f} d"


def summary(doc: dict) -> dict:
    """Counts over discovery/compliance.json: {hosts, status: {status: n hosts}, classes: {status: n}, drifted:
    {host: [classes]}, errors: {host: [classes]}, unreachable: [hosts], state_changed: [hosts], backup_stale: [hosts],
    collected_at}."""
    out = {"hosts": 0, "status": {s: 0 for s in STATUSES}, "classes": {s: 0 for s in STATUSES}, "drifted": {},
           "errors": {}, "unreachable": [], "state_changed": [], "backup_stale": [],
           "collected_at": doc.get("collected_at")}
    for h, e in sorted((doc.get("hosts") or {}).items()):
        if not isinstance(e, dict):
            continue
        out["hosts"] += 1
        st = e.get("status")
        if st in out["status"]:
            out["status"][st] += 1
        if st == "unreachable":
            out["unreachable"].append(h)
        for c, ce in sorted((e.get("classes") or {}).items()):
            cs = (ce or {}).get("status")
            if cs in out["classes"]:
                out["classes"][cs] += 1
            if cs == "drifted":
                out["drifted"].setdefault(h, []).append(c)
            elif cs == "error":
                out["errors"].setdefault(h, []).append(c)
        sc = e.get("state_changes") or {}
        if any(sc.get(k) for k in ("packages_added", "packages_removed", "packages_changed", "services_changed")):
            out["state_changed"].append(h)
        if (e.get("backup") or {}).get("stale"):
            out["backup_stale"].append(h)
    return out


def glance(doc: dict) -> str:
    """One warning for OVERVIEW.md's "At a glance" line, or ''."""
    s = summary(doc)
    parts = []
    if s["drifted"]:
        parts.append(f"{len(s['drifted'])} host{'s' if len(s['drifted']) != 1 else ''} drifted")
    if s["errors"]:
        parts.append(f"{len(s['errors'])} with errors")
    if s["unreachable"]:
        parts.append(f"{len(s['unreachable'])} unreachable")
    if s["backup_stale"]:
        parts.append(f"{len(s['backup_stale'])} without a recent backup")
    return ("Configuration: " + ", ".join(parts)) if parts else ""


def report_lines(doc: dict, now: dt.datetime | None = None) -> list[str]:
    """Markdown lines for drift.md and OVERVIEW.md: per host status, drifted and failing classes, state changes
    outside Ansible since the run before, the age of the last successful run. [] without data."""
    hosts = {h: e for h, e in (doc.get("hosts") or {}).items() if isinstance(e, dict)}
    if not hosts:
        return []
    s = summary(doc)
    head = (f"`discovery/compliance.json` from {doc.get('collected_at', '?')} (`config_plan.py`): "
            f"{s['status']['compliant']} compliant, {s['status']['drifted']} drifted, {s['status']['error']} with "
            f"errors, {s['status']['unreachable']} unreachable of {s['hosts']} host(s).")
    out = [head, ""]
    rows = []
    for h, e in sorted(hosts.items()):
        if e.get("status") == "compliant" and h not in s["state_changed"] and h not in s["backup_stale"]:
            continue
        cl = e.get("classes") or {}
        bad = [f"{c} {cl[c].get('status')}" for c in CLASSES if (cl.get(c) or {}).get("status") in ("drifted", "error")]
        sc = e.get("state_changes") or {}
        moved = [f"{len(sc[k])} {label}" for k, label in (("packages_added", "packages added"),
                                                           ("packages_removed", "packages removed"),
                                                           ("packages_changed", "packages changed"),
                                                           ("services_changed", "services changed")) if sc.get(k)]
        bk = e.get("backup") or {}
        rows.append(f"- `{h}`: {e.get('status', '?')}" + (f" — {', '.join(bad)}" if bad else "")
                    + (f"; outside Ansible since {sc.get('since', 'the run before')}: {', '.join(moved)}" if moved else "")
                    + ((f"; last backup {age_text(bk['last_success'], now)} ago" if bk.get("last_success")
                        else "; no successful backup recorded") if bk.get("stale") else "")
                    + f" (last successful run {age_text(e.get('last_success'), now)} ago)")
    out += rows or ["Every host is compliant."]
    return out + [""]
