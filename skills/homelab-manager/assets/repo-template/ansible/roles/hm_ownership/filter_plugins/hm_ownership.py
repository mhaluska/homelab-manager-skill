"""Ownership of configuration classes (homelab-manager, GitHub issue #249).

ansible/ownership.yml says, per site, group and host, which tool manages each setting class: `skill` (this repo's
hm_* roles apply it), `none` (nobody: the roles leave it alone) or the name of another tool (rudder, puppet, salt,
chef, cfengine, ...): the roles leave it alone and a run that asks for it by tag fails. playbooks/config.yml applies
a class only where it resolves to `skill`.

Resolution, later wins: default -> sites (the host's site_<name> group; a host in none: `default`) -> groups ->
hosts. In one entry `all` sets every class and a class key wins over `all`. Two groups of one host that set a class
to different owners are an error: settle it under hosts:.

Plain Python, no Ansible import: the homelab-manager scripts load this file too (config_plan.py, cm_migrate.py),
so the playbook and the reports never disagree about who owns what.
"""
from __future__ import annotations

import re

CLASSES = ("users", "packages", "services", "time", "resolver", "kernel", "locale", "logging", "autoupdates",
           "files", "firewall", "fail2ban", "hardening", "certificates", "mac", "storage", "backup")
# classes whose changes can lock someone out or lose data: marked in plans, need an explicit yes, never enforced
# by a scheduled run
RISKY = {"users": "sudo rules, key removal", "packages": "package removal", "firewall": "host firewall",
         "hardening": "sshd and PAM", "mac": "SELinux / AppArmor", "storage": "mounts, LVM, filesystems"}
SKILL, NONE = "skill", "none"
OWNER_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
TOP_KEYS = {"version", "default", "sites", "groups", "hosts", "enforce"}
SITE_PREFIX = "site_"
DEFAULT_SITE = "default"


def _entry_errors(where: str, entry) -> list[str]:
    if entry is None:
        return []
    if not isinstance(entry, dict):
        return [f"{where}: expected a mapping of class: owner, got {type(entry).__name__}"]
    out = []
    for k, v in entry.items():
        if k != "all" and k not in CLASSES:
            out.append(f"{where}: unknown class {k!r} (classes: all, {', '.join(CLASSES)})")
        if not isinstance(v, str) or not OWNER_RE.match(v):
            out.append(f"{where}.{k}: owner {v!r} is not skill, none or a tool name (lowercase word)")
    return out


def validate(table) -> list[str]:
    """Problems of an ownership table (an empty list when it is fine)."""
    if table is None:
        table = {}
    if not isinstance(table, dict):
        return ["ownership.yml: expected a mapping"]
    out = [f"ownership.yml: unknown key {k!r} (keys: {', '.join(sorted(TOP_KEYS))})" for k in table
           if k not in TOP_KEYS]
    if table.get("version", 1) != 1:
        out.append(f"ownership.yml: version {table.get('version')!r} is not supported (1)")
    out += _entry_errors("default", table.get("default"))
    for part in ("sites", "groups", "hosts"):
        sect = table.get(part)
        if sect is None:
            continue
        if not isinstance(sect, dict):
            out.append(f"{part}: expected a mapping of name: {{class: owner}}")
            continue
        for name, entry in sect.items():
            out += _entry_errors(f"{part}.{name}", entry)
    enforce = table.get("enforce") or []
    if not isinstance(enforce, list):
        out.append("enforce: expected a list of classes")
    else:
        for c in enforce:
            if c not in CLASSES:
                out.append(f"enforce: unknown class {c!r}")
            elif c in RISKY:
                out.append(f"enforce: {c} is a risky class ({RISKY[c]}): it is never applied without a yes")
    return out


def _expand(entry) -> dict:
    if not isinstance(entry, dict):
        return {}
    out = {c: entry["all"] for c in CLASSES} if isinstance(entry.get("all"), str) else {}
    out.update({k: v for k, v in entry.items() if k in CLASSES and isinstance(v, str)})
    return out


def resolve(table, host: str, groups) -> dict:
    """{owners: {class: owner}, owned: [classes the skill applies, in apply order], parity: [the classes a parity
    check covers: the skill's and another tool's], site: its site name (`default` in no site group), errors: [...]}
    for one host.
    groups: every group the host is in (group_names)."""
    table = table if isinstance(table, dict) else {}
    errors = validate(table)
    groups = sorted({str(g) for g in groups or []})
    owners = {c: NONE for c in CLASSES}
    owners.update(_expand(table.get("default")))
    sites = table.get("sites") if isinstance(table.get("sites"), dict) else {}
    mine = [g[len(SITE_PREFIX):] for g in groups if g.startswith(SITE_PREFIX)] or [DEFAULT_SITE]
    if len(mine) > 1:
        errors.append(f"{host}: in several site groups ({', '.join(SITE_PREFIX + s for s in mine)})")
    for s in mine:
        owners.update(_expand(sites.get(s)))
    gtab = table.get("groups") if isinstance(table.get("groups"), dict) else {}
    layer: dict = {}
    for g in groups:
        for c, v in _expand(gtab.get(g)).items():
            if c in layer and layer[c][1] != v:
                errors.append(f"{host}: groups {layer[c][0]} ({layer[c][1]}) and {g} ({v}) disagree on {c}: "
                              f"settle it under hosts.{host}")
            else:
                layer.setdefault(c, (g, v))
    owners.update({c: v for c, (_, v) in layer.items()})
    htab = table.get("hosts") if isinstance(table.get("hosts"), dict) else {}
    owners.update(_expand(htab.get(host)))
    return {"owners": owners, "owned": [c for c in CLASSES if owners[c] == SKILL],
            "parity": [c for c in CLASSES if owners[c] != NONE], "site": mine[0], "errors": errors}


def forced(ownership: dict, run_tags) -> list[str]:
    """The classes a run asks for by tag (--tags users,firewall) that the skill does not own on this host, as
    'class (owner)'. An empty list when the run names no class."""
    tags = {str(t) for t in run_tags or []}
    owners = (ownership or {}).get("owners") or {}
    return [f"{c} ({owners.get(c, NONE)})" for c in CLASSES if c in tags and owners.get(c, NONE) != SKILL]


def enforce_classes(table) -> list[str]:
    """The classes ownership.yml lets a scheduled run apply: listed under enforce, never a risky one."""
    raw = (table or {}).get("enforce") if isinstance(table, dict) else None
    return [c for c in CLASSES if c in (raw or []) and c not in RISKY]


class FilterModule:
    def filters(self):
        return {"hm_ownership_resolve": resolve, "hm_ownership_forced": forced}
