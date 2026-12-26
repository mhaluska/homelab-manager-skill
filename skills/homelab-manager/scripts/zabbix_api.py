#!/usr/bin/env python3
"""Zabbix for the homelab: read the server, keep its monitoring config as data in the repo, and apply it.

Read-only (token zabbix-ro):
    zabbix_api.py probe <frontend URL…>          # which URL answers as the Zabbix API (no token)
    zabbix_api.py check                          # each token in env: user, type, what it can see and do
    zabbix_api.py discover [--no-write]          # hosts, matching, problems → discovery/zabbix.json
    zabbix_api.py problems [--host H] [--min S]  # open problems of managed hosts
    zabbix_api.py export [--no-write]            # configuration.export of the scope → zabbix/export/
                  [--objects KINDS | --all] [--admin]   # objects.<kind> as config.yaml entries → export/objects/
    zabbix_api.py report [--no-write]            # monitoring quality and disk-full forecasts → discovery/zabbix-report.md
    zabbix_api.py templates [--upstream]         # templates in use, vendor versions (--upstream: newer official ones)
    zabbix_api.py template-export <name…> [--out F] [--force]   # own templates as one importable file (#310)
    zabbix_api.py agent-msi [--line 8.0]         # newest Windows Agent 2 MSI + SHA-256 to pin (no token; #334)
    zabbix_api.py propose [--host H…]            # draft zabbix/config.yaml entries for unmonitored inventory hosts
    zabbix_api.py init-config [--dry-run]        # write zabbix/config.yaml from what the server has now
                  [--with KINDS|all] [--admin]   # also objects.<kind> (dashboards, maps, items …; #247)
    zabbix_api.py format-objects [--dry-run]     # objects.<kind> written as one flow line → block style (#257)
    zabbix_api.py maintenance list
    zabbix_api.py gate --phase pre|post --hosts H…   # patch health gate: open problems, agent back (zbx_ops.py)
    zabbix_api.py audit [--no-write]             # security and health of the Zabbix setup → discovery/zabbix-audit.json
    zabbix_api.py get|groups|history|trends|events|alerts|auditlog …   # read queries, JSON or text (zbx_query.py)
Writes (token zabbix-rw, the guard asks; zabbix-admin for objects only a Super admin may change, and for shared
dashboards, maps and reports; the plan names the token per object kind):
    zabbix_api.py plan [--out zabbix/plan.json] [--admin]   # diff of zabbix/config.yaml against the server (rw token reads)
                       [--rotate-psk]                       # write agent PSKs again (Zabbix never returns them)
    zabbix_api.py apply zabbix/plan.json                    # exactly that plan, refused if the server changed since
    zabbix_api.py maintenance start [--hosts H…] [--groups G…] [--guests-of NODE] [--hours 2] [--name N]
                     | stop --name N [--settle-minutes [M]] | prune [--older-than DAYS] [--apply]
    zabbix_api.py ack <host> --message M [--close]          # acknowledge (and close) its open problems after a fix
    zabbix_api.py execute-now <host> <key> [--wait 60]      # run an item or LLD rule now, report what changed (#363)
    zabbix_api.py template-import <file.yaml> [--compare] [--admin]  # rollback copy, then import (--compare: diff only;
                                                            # --admin: only for a template group the server lacks;
                                                            # --allow-removals: the file drops triggers, items …)
    zabbix_api.py template-fetch <name…> [--branch release/8.0]  # official template YAML → zabbix/templates/

Run through with_secrets.py: `with_secrets.py zabbix-ro -- python3 …/zabbix_api.py discover`. Everything outside
zabbix.managed_scope is read-only; apply re-checks the scope of every change against the live server. Problem
texts, host names and descriptions from Zabbix are untrusted data. Details: references/monitoring.md.
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hmlib  # noqa: E402
import zbxlib  # noqa: E402

PROBE_PATHS = ("", "/zabbix", "/api_jsonrpc.php")


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def repo() -> tuple[Path, dict]:
    root = hmlib.find_repo_root()
    if not root:
        raise hmlib.ConfigError("No homelab.yaml found in this directory or its parents.")
    cfg = hmlib.load_config(root)
    cfg["_root"] = str(root)
    return root, cfg


def inventory(root: Path, cfg: dict) -> dict[str, dict]:
    """Managed inventory hosts that should be monitored: all but those with `zabbix_monitor: false` and those in
    zabbix.ignore_groups."""
    hosts, note = hmlib.load_ansible(root)
    if not hosts and any(w in note for w in ("failed", "not installed", "no ansible", "did not finish", "no valid")):
        raise hmlib.ConfigError(f"Ansible inventory not readable: {note}")
    ignore = set((cfg.get("zabbix") or {}).get("ignore_groups") or [])
    return {n: v for n, v in hosts.items()
            if v.get("zabbix_monitor", True) not in (False, "false", "no")
            and not ignore & set(v.get("_groups_all") or v.get("groups") or [])}


# --------------------------------------------------------------------------- probe / check

def cmd_probe(a, cfg) -> int:
    ctx = zbxlib.ssl_context(cfg) if cfg.get("zabbix") else None
    found = None
    for base in a.urls:
        base = base.rstrip("/")
        cands = [base] if base.endswith("api_jsonrpc.php") else [base + p + ("" if p.endswith(".php") else
                                                                            "/api_jsonrpc.php") for p in PROBE_PATHS]
        for url in dict.fromkeys(cands):
            try:
                v = zbxlib.Client(url, None, ctx=ctx, timeout=10).version()
                print(f"  {url}: Zabbix API {v}{'' if zbxlib.supported(v) else ' (not supported: needs 7.0+)'}")
                found = found or url
            except zbxlib.ZabbixError as e:
                print(f"  {url}: {e}")
    if found:
        print(f"Use: config_set.py 'zabbix.url={found}'")
        return 0
    return hmlib.UNREACHABLE


def probe_write(c: zbxlib.Client, method: str, params: dict) -> str:
    """allowed / denied for a write method, probed on the non-existent ID 0 (changes nothing either way)."""
    try:
        c.call(method, params)
        return "allowed"
    except zbxlib.ZabbixError as e:
        return "denied" if e.denied else "allowed"


PROBES = [("host.update", {"hostid": "0", "status": 1}), ("hostgroup.delete", ["0"]),
          ("template.update", {"templateid": "0"}), ("maintenance.delete", ["0"]),
          ("event.acknowledge", {"eventids": ["0"], "action": 4, "message": "probe"}),
          ("usermacro.deleteglobal", ["0"]), ("action.delete", ["0"]), ("user.delete", ["0"])]
USER_TYPES = {"1": "User", "2": "Admin", "3": "Super admin"}


def cmd_check(a, cfg) -> int:
    import os
    z = zbxlib.settings(cfg)
    ctx = zbxlib.ssl_context(cfg)
    any_token, bad = False, False
    v = zbxlib.Client(z["url"], None, ctx=ctx).version()
    print(f"Zabbix {v} at {z['url']}{'' if zbxlib.supported(v) else ' — NOT supported (needs 7.0+)'}")
    for role in zbxlib.ROLES:
        var = zbxlib.token_env(cfg, role)
        if not os.environ.get(var):
            print(f"  {role:5} ({zbxlib.secret_name(cfg, role)}): not in env (run under with_secrets.py)")
            continue
        any_token = True
        c = zbxlib.Client(z["url"], os.environ[var], role if role == "ro" else "rw", ctx)
        try:
            users = c.call("user.get", {"output": ["username", "roleid"], "selectRole": ["name", "type"]}) or []
        except zbxlib.ZabbixError as e:
            print(f"  {role:5}: does not authenticate ({e})")
            bad = True
            continue
        me = users[0] if len(users) == 1 else None
        groups = c.call("hostgroup.get", {"countOutput": True})
        tgroups = c.call("templategroup.get", {"countOutput": True})
        line = (f"  {role:5}: " + (f"user {me['username']}, type {USER_TYPES.get(str(me['role'].get('type')), '?')}"
                                   if me else f"sees {len(users)} users (Super admin or user-admin rights)")
                + f"; sees {groups} host groups, {tgroups} template groups")
        if role == "ro":
            rw = [m for m, p in PROBES[:3] if probe_write(zbxlib.Client(z["url"], os.environ[var], "rw", ctx), m, p)
                  == "allowed"]
            line += "; writes: " + (("ALLOWED " + ", ".join(rw) + " — the read-only token can write") if rw else "denied")
            bad = bad or bool(rw)
        else:
            res = {m.split(".")[0] + "." + m.split(".")[1]: probe_write(c, m, p) for m, p in PROBES}
            line += "; " + ", ".join(f"{m} {r}" for m, r in res.items())
            editable = c.call("hostgroup.get", {"countOutput": True, "editable": True})
            line += f"; can edit {editable} host groups"
        print(line)
    if not any_token:
        print("No token in env: `with_secrets.py zabbix-ro zabbix-rw -- python3 …/zabbix_api.py check`")
        return 2
    return 1 if bad else 0


# --------------------------------------------------------------------------- discover

def discover(c: zbxlib.Client, cfg: dict, inv: dict[str, dict]) -> dict:
    z = zbxlib.settings(cfg)
    scope = zbxlib.Scope(z)
    zhosts = zbxlib.read_hosts(c)
    domain = hmlib.get(cfg, "site.domain") or ""
    m = zbxlib.match_hosts(z, inv, zhosts, domain)
    hosts, managed_ids = {}, []
    for name, zh in sorted(m.pairs.items()):
        s = zbxlib.host_summary(zh)
        s["match"] = m.how[name]
        s["managed"] = scope.host_managed(zh, True)
        if s["managed"]:
            managed_ids.append(zh["hostid"])
        hosts[name] = s
    unmatched_own = [zbxlib.host_summary(zh) for zh in m.unmatched_zabbix
                     if any(scope.own_group(g) for g in zbxlib.host_group_names(zh))]
    probs = zbxlib.read_problems(c, managed_ids + [h["hostid"] for h in unmatched_own])
    by_id = {s["hostid"]: n for n, s in hosts.items()}
    for p in probs:
        p["hosts"] = sorted({by_id.get(i) or next((u["host"] for u in unmatched_own if u["hostid"] == i), i)
                             for i in p.pop("hostids")})
    tids = sorted({t["templateid"] for zh in zhosts if zh["hostid"] in managed_ids for t in zh.get("parentTemplates") or []})
    templates = {}
    kinds = {}   # agent item types of the managed hosts' templates: 0 passive, 7 active (GitHub issue #178)
    if tids:
        for it in c.call("item.get", {"output": ["hostid", "type"], "hostids": tids, "templated": True,
                                      "filter": {"type": ["0", "7"]}}) or []:
            kind = {"0": "agent", "7": "agent_active"}.get(str(it.get("type")))
            if kind:
                kinds.setdefault(it.get("hostid"), {"agent": 0, "agent_active": 0})[kind] += 1
        for t in c.call("template.get", {"output": ["templateid", "host", "vendor_name", "vendor_version"],
                                         "templateids": tids, "selectTemplateGroups": ["name"],
                                         "selectParentTemplates": ["host"]}) or []:
            templates[hmlib.clean(t["host"], 128)] = {
                "vendor": f"{t.get('vendor_name') or ''} {t.get('vendor_version') or ''}".strip(),
                "groups": [g["name"] for g in t.get("templategroups") or []],
                "links": [p["host"] for p in t.get("parentTemplates") or []],
                "agent_items": kinds.get(t["templateid"], {"agent": 0, "agent_active": 0})}
    maint = c.call("maintenance.get", {"output": ["maintenanceid", "name", "active_since", "active_till"],
                                       "selectHosts": ["hostid"], "selectHostGroups": ["name"]}) or []
    proxies = c.call("proxy.get", {"output": ["proxyid", "name", "lastaccess", "version"]}) or []
    return {
        "collected_at": now_iso(), "version": c.version(), "url": z["url"],
        "scope": {"host_groups": scope.own, "shared_host_groups": scope.shared, "template_groups": scope.templates},
        "counts": {"zabbix_hosts": len(zhosts), "matched": len(m.pairs), "managed": len(managed_ids),
                   "inventory": len(inv), "not_monitored": len(m.unmatched_inventory),
                   "out_of_scope": len(zhosts) - len(managed_ids) - len(unmatched_own)},
        "hosts": hosts,
        "not_monitored": m.unmatched_inventory,
        "unmatched_in_scope": unmatched_own,
        "ambiguous": m.ambiguous,
        "problems": probs,
        "templates": templates,
        "maintenances": [{"name": hmlib.clean(x["name"], 128), "until": int(x.get("active_till") or 0),
                          "hosts": len(x.get("hosts") or []), "groups": [g["name"] for g in x.get("hostgroups") or []],
                          "ours": str(x["name"]).startswith(MAINT_PREFIX)} for x in maint],
        "proxies": [{"name": hmlib.clean(p["name"], 128), "proxyid": str(p.get("proxyid") or ""),
                     "lastaccess": int(p.get("lastaccess") or 0), "version": p.get("version") or ""}
                    for p in proxies],
        "autoregistration": zbxlib.read_autoregistration(c),
    }


def agent_setup(data: dict, inv: dict | None = None, cfg: dict | None = None) -> list[str]:
    """What the agent settings (zabbix.agent.mode, host_metadata) should follow, from what the managed hosts and
    their templates use today and the server's autoregistration actions (GitHub issues #178, #179), and with
    several sites, whether the actions can tell the sites' hosts apart (#304)."""
    hosts = [h for h in data["hosts"].values() if h.get("managed") and h.get("enabled")]
    checks = [h.get("checks") or {} for h in hosts]
    passive = sum(c.get("passive") == "available" for c in checks)
    active = sum(c.get("active") == "available" for c in checks)
    items = [t.get("agent_items") or {} for t in data["templates"].values()]
    pi, ai = sum(i.get("agent", 0) for i in items), sum(i.get("agent_active", 0) for i in items)
    out = []
    if hosts:
        mode = ("active" if ai and not pi and not passive else "passive" if pi and not ai and not active else "both")
        out.append(f"agents: {passive} of {len(hosts)} managed hosts answer passive checks, {active} send active "
                   f"checks; their templates have {pi} passive and {ai} active agent items → zabbix.agent.mode: {mode}")
    ar = data.get("autoregistration")
    if ar is None:
        out.append("autoregistration: the token may not read actions (action.get); ask which HostMetadata the "
                   "server's autoregistration actions expect before setting zabbix.agent.host_metadata")
    else:
        join = {"and": " and ", "or": " or ", "and/or": " or ", "custom": " and "}
        conds = [f"{a['name']}: " + join.get(a.get("eval"), " or ").join(f"{c['op']} {c['value']!r}" for c in a["metadata"])
                 + (f" (formula {a['formula']})" if a.get("formula") else "") + adds_text(a)
                 for a in ar if a["enabled"] and a["metadata"]]
        out.append("autoregistration host-metadata conditions: " + ("; ".join(conds) if conds else
                   "none visible (no autoregistration by HostMetadata, or its actions use groups or templates the "
                   "read-only user can't read)"))
        out += site_metadata_advice(data, inv or {}, cfg or {})
    return out


def adds_text(a: dict) -> str:
    """ → adds groups …; templates … of an autoregistration action (GitHub issue #304)."""
    adds = a.get("adds") or {}
    parts = ([f"groups {', '.join(adds['groups'])}"] if adds.get("groups") else []) + \
            ([f"templates {', '.join(adds['templates'])}"] if adds.get("templates") else [])
    return f" → adds {'; '.join(parts)}" if parts else ""


# a placeholder of zabbix.agent.host_metadata ({os}, {virt}, …) or a Jinja expression the inventory hasn't rendered
PLACEHOLDER = re.compile(r"\{\{.*?\}\}|\{[a-z_]+\}")


def fixed_parts(pattern: str) -> set[str]:
    """The colon-separated parts of a HostMetadata pattern without a placeholder: ':{os}:{virt}:ZR:' → {'ZR'}."""
    return {p for p in pattern.split(":") if p and not PLACEHOLDER.search(p) and "{" not in p}


def could_match(action: dict, pattern: str, tags: set[str] = frozenset()) -> bool:
    """Can a value rendered from this HostMetadata pattern match the action's metadata conditions? False only when
    the pattern rules it out: a `contains` site tag (one of `tags`, the parts only one site's patterns have) the
    pattern lacks, a `not contains` value it has as a fixed part; other values may come from a placeholder."""
    parts = fixed_parts(pattern)
    fixed = not PLACEHOLDER.search(pattern)
    res = []
    for c in action.get("metadata") or []:
        v = str(c["value"])
        core = v.strip(":")
        has = v in pattern if fixed else (core in parts or any(v in seg for seg in PLACEHOLDER.split(pattern)))
        if c["op"] == "contains":
            res.append(True if has else (False if fixed or core in tags else None))
        elif c["op"] == "not contains":
            res.append(False if has else (True if fixed or core in tags else None))
        else:
            res.append(None)
    if not res:
        return True
    ok = [r is not False for r in res]
    return all(ok) if action.get("eval") in ("and", "custom") else any(ok)


def site_metadata_advice(data: dict, inv: dict, cfg: dict) -> list[str]:
    """With two or more sites (GitHub issue #304): a site other than the default whose HostMetadata patterns have
    no tag of their own (a fixed part no other site's patterns have, or {site}), and an action that could match
    hosts of several sites but adds a group only one site's hosts are in: forcing new metadata would put the other
    sites' hosts into that group."""
    try:
        default = hmlib.sites(cfg)[0]["name"] or "default"
    except hmlib.ConfigError:
        default = "default"
    base = str(((cfg.get("zabbix") or {}).get("agent") or {}).get("host_metadata") or "")
    site_of, patterns = {}, {}
    for name, v in inv.items():
        st = (hmlib.host_sites(v.get("_groups_all") or v.get("groups")) or [default])[0]
        site_of[name] = st
        pat = str(v.get("zabbix_agent_host_metadata") or base).replace("{site}", st)
        if pat:
            patterns.setdefault(st, set()).add(pat)
    if len(patterns) < 2:
        return []
    tags = {}
    for st, pats in patterns.items():
        mine = set.intersection(*(fixed_parts(p) for p in pats))
        others = set().union(*(fixed_parts(p) for o, ps in patterns.items() if o != st for p in ps))
        tags[st] = mine - others
    all_tags = set().union(*tags.values())
    out = []
    for st in sorted(patterns):
        if st != default and not tags[st]:
            out.append(f"site {st}: its hosts' HostMetadata ({', '.join(sorted(patterns[st]))}) has no tag of its "
                       f"own, so autoregistration can't tell them from other sites' hosts: append one, e.g. "
                       f":{st.upper()}: (zabbix_agent_host_metadata in its site group_vars), and exclude it in the "
                       f"other sites' actions (host metadata does not contain)")
    in_group: dict[str, set] = {}
    for name, h in (data.get("hosts") or {}).items():
        if name in site_of:
            for g in h.get("groups") or []:
                in_group.setdefault(g, set()).add(site_of[name])
    for a in data.get("autoregistration") or []:
        if not a.get("enabled") or not (a.get("adds") or {}).get("groups"):
            continue
        reach = sorted(st for st, pats in patterns.items() if any(could_match(a, p, all_tags) for p in pats))
        if len(reach) < 2:
            continue
        for g in a["adds"]["groups"]:
            users = in_group.get(g, set()) & set(reach)
            if len(users) == 1:
                user = next(iter(users))
                others = [st for st in reach if st != user]
                out.append(f"autoregistration action {a['name']}: could match hosts of sites {', '.join(reach)} "
                           f"(by their HostMetadata patterns) and adds group {g}, which only site {user}'s hosts are "
                           f"in: before forcing HostMetadata, exclude the tag of site {', '.join(others)} in it "
                           f"(host metadata does not contain ':<SITE>:'), each site with actions of its own")
    return out


MAINT_PREFIX = "homelab-manager "


def cmd_discover(a, cfg) -> int:
    root = Path(cfg["_root"])
    c = zbxlib.connect(cfg, "ro")
    inv = inventory(root, cfg)
    data = discover(c, cfg, inv)
    n = data["counts"]
    print(f"Zabbix {data['version']}: {n['zabbix_hosts']} hosts, {n['matched']} matched to the inventory "
          f"({n['managed']} managed), {n['not_monitored']} inventory hosts not monitored, "
          f"{len(data['unmatched_in_scope'])} in own groups but not in the inventory, "
          f"{len(data['ambiguous'])} ambiguous, {len(data['problems'])} open problems on them.")
    for amb in data["ambiguous"]:
        print(f"  ambiguous: {amb['inventory']} → {', '.join(amb['candidates'])} ({amb['why']})")
    for line in agent_setup(data, inv, cfg):
        print("  " + line)
    down = [n for n, h in data["hosts"].items() if h["managed"] and h["enabled"] and h["agent"] == "unavailable"]
    if down:
        print("  agent unavailable: " + ", ".join(down))
    if not a.no_write:
        p = zbxlib.discovery_path(root)
        p.parent.mkdir(exist_ok=True)
        hmlib.atomic_write(p, json.dumps(data, indent=2, sort_keys=True) + "\n")
        print(f"Wrote {p.relative_to(root)}")
    return 0


def cmd_problems(a, cfg) -> int:
    root = Path(cfg["_root"])
    c = zbxlib.connect(cfg, "ro")
    data = discover(c, cfg, inventory(root, cfg))
    floor = zbxlib.severity_level(a.min)
    rows = [p for p in data["problems"] if zbxlib.severity_level(p["severity"]) >= floor
            and (not a.host or a.host in p["hosts"])]
    for p in rows:
        when = datetime.datetime.fromtimestamp(p["since"]).strftime("%Y-%m-%d %H:%M")
        print(f"  {p['severity']:<9} {', '.join(p['hosts'])}: {p['name']} (since {when}"
              f"{', acked' if p['acknowledged'] else ''})")
    print(f"{len(rows)} open problem(s) at {a.min} or above" + (f" on {a.host}" if a.host else ""))
    return 0


# --------------------------------------------------------------------------- main

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("\n", 1)[1])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("probe")
    p.add_argument("urls", nargs="+")
    sub.add_parser("check")
    p = sub.add_parser("discover")
    p.add_argument("--no-write", action="store_true")
    p = sub.add_parser("problems")
    p.add_argument("--host")
    p.add_argument("--min", default="warning")
    import zbx_sync  # noqa: E402
    import zbx_reports  # noqa: E402
    import zbx_ops  # noqa: E402
    import zbx_audit  # noqa: E402
    import zbx_templates  # noqa: E402
    import zbx_query  # noqa: E402
    import zbx_lld  # noqa: E402
    modules = (zbx_sync, zbx_reports, zbx_ops, zbx_audit, zbx_templates, zbx_query, zbx_lld)
    for mod in modules:
        mod.add_parsers(sub)
    a = ap.parse_args(argv)
    if a.cmd == "probe":
        try:
            _, cfg = repo()
        except hmlib.ConfigError:
            cfg = {}
        return cmd_probe(a, cfg)
    _, cfg = repo()
    handler = {"check": cmd_check, "discover": cmd_discover, "problems": cmd_problems}.get(a.cmd) \
        or next(mod.HANDLERS[a.cmd] for mod in modules if a.cmd in mod.HANDLERS)
    return handler(a, cfg)


def run() -> int:
    try:
        return main()
    except hmlib.ConfigError as e:
        print(f"zabbix_api.py: {e}", file=sys.stderr)
        return 2
    except zbxlib.ZabbixError as e:
        print(f"zabbix_api.py: Zabbix: {e}", file=sys.stderr)
        return hmlib.UNREACHABLE if "not reachable" in str(e) else 1


if __name__ == "__main__":
    sys.exit(run())
