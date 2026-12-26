"""Zabbix around changes: maintenance windows, health gates for patching, acknowledging problems (#169, #170).

    zabbix_api.py maintenance list
    zabbix_api.py maintenance start [--hosts H…] [--groups G…] [--guests-of NODE] [--hours 2] [--name N]  (rw)
    zabbix_api.py maintenance stop --name N [--settle-minutes [M]]                          (rw token)
    zabbix_api.py maintenance prune [--older-than DAYS] [--apply]                           (preview: ro; --apply: rw)
    zabbix_api.py gate --phase pre|post --hosts H… [--min high] [--since EPOCH] [--settle 600]  (ro token)
    zabbix_api.py ack <host> --message M [--commit REF] [--close] [--min warning]           (rw token)

Hosts are inventory names or zabbix/config.yaml `hosts:` keys, as `plan` manages them (GitHub issue #294); only
managed Zabbix hosts (matched, in scope) are touched, the rest is listed with the reason and skipped. Windows the skill opens are named `homelab-manager <name>` and always end by themselves (default
zabbix.maintenance_hours, at most 24 h): a failed run can't leave alerts muted. Others' windows are only listed.
`maintenance stop` deletes the window at once; with --settle-minutes (after a passed gate) it is shortened to end by
itself after M minutes (default zabbix.maintenance_settle_minutes, 15; 0 = delete), never later than it would have,
so lower-severity problems from the restart clear without an alert (GitHub issue #365).
`maintenance prune` removes ended windows the skill opened (prefix and "Opened by homelab-manager" description) that
ended more than --older-than days ago (default 1, 0 = every ended one); without --apply it only lists them (GitHub
issue #348). --name takes the name with or without that prefix, as `list` shows it (GitHub issue #207).
--groups G…: a window on host groups (own groups, managed_scope.host_groups), each with every group under it, so it
mutes every host there, inventory-matched or not; refused when it would cover no host. --guests-of a standalone
node adds its site's zabbix.site_groups (GitHub issue #196).
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import hmlib
import zbxlib

PREFIX = zbxlib.MAINTENANCE_PREFIX
MAX_HOURS = 24
SETTLE_MINUTES = 15             # zabbix.maintenance_settle_minutes when the repo doesn't set it
MIN_PERIOD = 300                # the API refuses a shorter time period (CMaintenance.php, `period`: 5 minutes)
OPENED_BY = "Opened by homelab-manager"


GONE = ("absent", "decommissioned")


def config_hosts(root: Path) -> dict[str, str]:
    """{zabbix/config.yaml `hosts:` key: its status} (defaults: status applies; "" for none). plan/apply keep every
    entry but `status: absent` or `decommissioned` in Zabbix (GitHub issue #294). No config.yaml: none."""
    import zbx_sync
    conf = zbxlib.load_yaml(root / zbx_sync.CONFIG)
    if not isinstance(conf, dict) or not isinstance(conf.get("hosts"), dict):
        return {}
    default = (conf.get("defaults") or {}).get("status") or ""
    return {str(n): str((e.get("status") if isinstance(e, dict) else None) or default)
            for n, e in conf["hosts"].items()}


def managed_hosts(c: zbxlib.Client, cfg: dict, names: list[str],
                  why: dict[str, str] | None = None) -> tuple[dict[str, dict], list[str]]:
    """({host name: Zabbix host}, [names that are not managed Zabbix hosts]). The hosts are those `plan` manages
    too: the Ansible inventory and the zabbix/config.yaml `hosts:` entries (GitHub issue #294), matched by the same
    host_match rules. `why`, when given, gets the reason for each name left out."""
    import zabbix_api
    root = Path(cfg["_root"])
    z = zbxlib.settings(cfg)
    inv = zabbix_api.inventory(root, cfg)
    conf_hosts = config_hosts(root)
    # a config-only host has no inventory data, as in zbx_sync.build_plan
    known = {**{n: {} for n, st in conf_hosts.items() if st not in GONE}, **inv}
    short: dict[str, list[str]] = {}
    for n in known:
        short.setdefault(n.split(".")[0], []).append(n)
    reasons: dict[str, str] = {}
    want = {}                       # host name → the name asked for
    for n in names:
        # a Proxmox guest name that is the short name of exactly one known host stands for it
        hits = [n] if n in known else sorted(short.get(n) or [])
        if len(hits) > 1:
            reasons[n] = f"ambiguous: the short name of {', '.join(hits)}"
        elif not hits and n in conf_hosts:
            reasons[n] = f"status {conf_hosts[n]} in zabbix/config.yaml"
        elif not hits:
            reasons[n] = "not in the Ansible inventory or zabbix/config.yaml hosts:"
        want[hits[0] if len(hits) == 1 else n] = n
    # every known host: a Zabbix host two of them claim is ambiguous and never touched
    m = zbxlib.match_hosts(z, known, zbxlib.read_hosts(c), hmlib.get(cfg, "site.domain") or "")
    scope = zbxlib.Scope(z)
    found = {n: zh for n, zh in m.pairs.items() if n in want and scope.host_managed(zh, True)}
    amb = {n.strip(): a for a in m.ambiguous for n in a["inventory"].split(",")}
    for n, asked in want.items():
        if n in found or asked in reasons:
            continue
        if n in amb:
            reasons[asked] = f"ambiguous in Zabbix ({amb[n]['why']}: {', '.join(amb[n]['candidates'])})"
        elif n in m.pairs:
            zh = m.pairs[n]
            reasons[asked] = (f"Zabbix host {zh['host']} is outside zabbix.managed_scope "
                              f"({', '.join(zbxlib.host_group_names(zh)) or 'no group'})")
        else:
            reasons[asked] = "no matching Zabbix host"
    if why is not None:
        why.update(reasons)
    return found, sorted(asked for n, asked in want.items() if n not in found)


def guests_of(root: Path, node: str) -> tuple[list[str], dict]:
    """(names of the running guests that patching a Proxmox node stops, keeps until the reboot or moves, the plan)
    from its pve_node_plan.py plan (discovery/pve-patch.json). A guest name that is also an inventory name gets a
    window too."""
    for plans in hmlib.site_parts(hmlib.discovery_file(root, "pve-patch"), "pve_node_plan.py").values():
        plan = (plans or {}).get(node) if isinstance(plans, dict) else None
        if isinstance(plan, dict):
            return [str(g["name"]) for g in plan.get("guests") or []
                    if g.get("name") and g.get("action") in ("stop", "keep", "migrate", "ha")], plan
    raise hmlib.ConfigError(f"no patch plan for node {node} in discovery/pve-patch.json: run pve_node_plan.py {node}")


def site_groups(cfg: dict, site_name: str | None) -> list[str]:
    """zabbix.site_groups[<site>]: the host groups of a location, for windows that cover every host there (a
    standalone node's reboot takes them all down), inventory-matched or not (GitHub issue #196)."""
    sg = zbxlib.settings(cfg).get("site_groups") or {}
    v = sg.get(hmlib.site_key(hmlib.site(cfg, site_name or None))) if isinstance(sg, dict) else None
    return [str(x) for x in (v if isinstance(v, list) else [v] if v else [])]


def group_tree(c: zbxlib.Client, cfg: dict, wanted: list[str]) -> tuple[list[dict], set[str], list[str]]:
    """(host groups of the window, their host IDs, groups left out as outside the scope): each group and every
    group under it (G and G/…), since a Zabbix window covers only a group's direct members and site parent groups
    often hold none. Only own groups (managed_scope.host_groups): a shared group's other hosts are not ours."""
    scope = zbxlib.Scope(zbxlib.settings(cfg))
    rows = c.call("hostgroup.get", {"output": ["groupid", "name"], "selectHosts": ["hostid"]}) or []
    under = lambda r, g: r["name"] == g or r["name"].startswith(g + "/")
    missing = [g for g in wanted if not any(under(r, g) for r in rows)]
    if missing:
        raise hmlib.ConfigError(f"no host group {', '.join(missing)} (nor one under it) on the server")
    tree = [r for r in rows if any(under(r, g) for g in wanted)]
    inside = [r for r in tree if scope.own_group(r["name"])]
    if not inside:
        raise hmlib.ConfigError(f"{', '.join(wanted)}: outside zabbix.managed_scope.host_groups, no window for them")
    hostids = {str(h["hostid"]) for r in inside for h in r.get("hosts") or []}
    return inside, hostids, sorted(r["name"] for r in tree if r not in inside)


def unmatched_zabbix_hosts(c: zbxlib.Client, names: list[str], covered: set[str]) -> list[str]:
    """Zabbix hosts named like guests that match no inventory host (a VM not onboarded yet): no host window for
    them, so name them before the window opens (GitHub issue #196)."""
    if not names:
        return []
    want = {n.split(".")[0].lower() for n in names}
    return sorted(h["host"] for h in c.call("host.get", {"output": ["hostid", "host", "name"]}) or []
                  if str(h["hostid"]) not in covered
                  and ({str(h.get("host") or "").split(".")[0].lower(), str(h.get("name") or "").split(".")[0].lower()}
                       & want))


def prune_maintenance(a, cfg) -> int:
    """Delete ended windows the skill opened (name prefix and description), older than --older-than days (#348)."""
    days = getattr(a, "older_than", None)
    days = 1.0 if days is None else float(days)
    if days < 0:
        raise hmlib.ConfigError("--older-than must be 0 or more days")
    apply = bool(getattr(a, "apply", False))
    c = zbxlib.connect(cfg, "rw" if apply else "ro")
    rows = c.call("maintenance.get", {"output": ["maintenanceid", "name", "description", "active_since", "active_till"],
                                      "selectHosts": ["hostid"], "search": {"name": PREFIX},
                                      "startSearch": True}) or []
    cutoff = time.time() - days * 86400
    ours = [r for r in rows if str(r.get("name") or "").startswith(PREFIX)
            and str(r.get("description") or "").startswith(OPENED_BY)]
    old = [r for r in ours if 0 < int(r.get("active_till") or 0) <= cutoff]
    left = len(rows) - len(old)
    for r in old:
        print(f"  {hmlib.clean(r['name'], 80)}: ended "
              f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(int(r['active_till'])))}, "
              f"{len(r.get('hosts') or [])} host(s)")
    if not old:
        print(f"No ended maintenance window to prune (older than {days:g} day(s), opened by homelab-manager); "
              f"{left} other window(s) left alone.")
        return 0
    if not apply:
        print(f"{len(old)} ended window(s) would be deleted; {left} other window(s) left alone. "
              "Run again with --apply to delete them.")
        return 0
    c.call("maintenance.delete", [r["maintenanceid"] for r in old])
    print(f"Deleted {len(old)} ended window(s); {left} other window(s) left alone.")
    return 0


def settle_minutes(z: dict, given) -> float:
    """Minutes a window stays open after a passed gate: --settle-minutes M, else zabbix.maintenance_settle_minutes."""
    v = z.get("maintenance_settle_minutes") if given == "config" else given
    try:
        minutes = float(SETTLE_MINUTES if v is None or v == "" else v)
    except (TypeError, ValueError):
        minutes = -1
    if not 0 <= minutes <= MAX_HOURS * 60:
        raise hmlib.ConfigError(f"zabbix.maintenance_settle_minutes / --settle-minutes must be a number from 0 to "
                                f"{MAX_HOURS * 60}")
    return minutes


def window_times(since: int, till: int) -> dict:
    """The time fields of a window from since to till: one period over all of it. A window shorter than the API's
    minimum starts earlier instead of ending later, so nothing stays muted longer than asked."""
    since = min(since, till - MIN_PERIOD)
    return {"active_since": since, "active_till": till,
            "timeperiods": [{"timeperiod_type": 0, "start_date": since, "period": till - since}]}


def stop_maintenance(c: zbxlib.Client, name: str, window: dict, minutes: float) -> int:
    """Delete the window, or with minutes > 0 let an active one end by itself after them (GitHub issue #365)."""
    now = int(time.time())
    since, till = int(window.get("active_since") or 0), int(window.get("active_till") or 0)
    if minutes and since <= now < till:
        end = -(-(now + int(minutes * 60)) // 60) * 60          # Zabbix cuts times to whole minutes
        if end < till:
            c.call("maintenance.update", {"maintenanceid": window["maintenanceid"], **window_times(since, end)})
        print(f"Maintenance window {name!r} stays open until {time.strftime('%H:%M', time.localtime(min(end, till)))} "
              "while the services settle, then ends by itself.")
        return 0
    c.call("maintenance.delete", [window["maintenanceid"]])
    print(f"Closed maintenance window {name!r}.")
    return 0


def cmd_maintenance(a, cfg) -> int:
    z = zbxlib.settings(cfg)
    settle = getattr(a, "settle_minutes", None)
    if settle is not None and a.action != "stop":
        raise hmlib.ConfigError("--settle-minutes goes with maintenance stop")
    if a.action == "list":
        c = zbxlib.connect(cfg, "ro")
        rows = c.call("maintenance.get", {"output": ["maintenanceid", "name", "active_since", "active_till"],
                                          "selectHosts": ["host"], "selectHostGroups": ["name"]}) or []
        now = time.time()
        for r in rows:
            till = int(r.get("active_till") or 0)
            state = "active" if int(r.get("active_since") or 0) <= now < till else "ended" if till <= now else "planned"
            ours = str(r["name"]).startswith(PREFIX)
            print(f"  {'*' if ours else ' '} {hmlib.clean(r['name'], 80)}: {state} until "
                  f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(till))}, {len(r.get('hosts') or [])} host(s)"
                  + (f", groups {', '.join(g['name'] for g in r.get('hostgroups') or [])}" if r.get("hostgroups") else ""))
        print(f"{len(rows)} maintenance window(s); * = opened by homelab-manager")
        return 0
    if a.action == "prune":
        return prune_maintenance(a, cfg)
    minutes = 0.0 if settle is None else settle_minutes(z, settle)
    c = zbxlib.connect(cfg, "rw")
    # --name as `list` shows it (with the prefix) or without it: never a doubled prefix (GitHub issue #207)
    base = (a.name or "").strip()
    base = base[len(PREFIX):].strip() if base.lower().startswith(PREFIX.lower()) else base
    name = PREFIX + (base or time.strftime("patch %Y-%m-%d %H:%M"))
    existing = next((r for r in c.call("maintenance.get", {"output": ["maintenanceid", "name", "active_since",
                                                                       "active_till"],
                                                            "selectHosts": ["hostid"], "selectHostGroups": ["groupid"],
                                                            "filter": {"name": name}}) or []), None)
    if a.action == "stop":
        if not base:
            raise hmlib.ConfigError("maintenance stop needs --name (the name it was started with, or as `list` shows it)")
        if existing is None:
            print(f"No maintenance window {name!r}: nothing to stop.")
            return 0
        return stop_maintenance(c, name, existing, minutes)
    names = list(a.hosts or [])
    groups = list(getattr(a, "groups", None) or [])
    guests = []
    if a.guests_of:
        guests, plan = guests_of(Path(cfg["_root"]), a.guests_of)
        names += [n for n in guests if n not in names]
        if plan.get("standalone"):
            sg = site_groups(cfg, plan.get("site"))
            groups += [g for g in sg if g not in groups]
            print(f"  {a.guests_of} is a standalone node: its reboot takes the whole location down — "
                  + (f"site groups {', '.join(sg)} (zabbix.site_groups) are in the window" if sg else
                     "set zabbix.site_groups for its site so the window covers hosts the inventory doesn't know"))
    if not names and not groups:
        raise hmlib.ConfigError("maintenance start needs --hosts, --groups and/or --guests-of NODE")
    hours = float(a.hours or z.get("maintenance_hours") or 2)
    if not 0 < hours <= MAX_HOURS:
        raise hmlib.ConfigError(f"--hours must be between 0 and {MAX_HOURS}")
    group_rows, group_hosts, outside = group_tree(c, cfg, groups) if groups else ([], set(), [])
    if groups and not group_hosts:
        raise hmlib.ConfigError(f"host groups {', '.join(r['name'] for r in group_rows)} hold no host: a window on "
                                "them would mute nothing (are the site's hosts in another group?). No window opened.")
    if outside:
        print(f"  outside managed_scope.host_groups, left out: {', '.join(outside)}")
    why: dict[str, str] = {}
    found, skipped = managed_hosts(c, cfg, names, why) if names else ({}, [])
    if skipped:
        print("  not managed Zabbix hosts (no host window for them): "
              + ", ".join(f"{n} ({why[n]})" if n in why else n for n in skipped))
    loose = unmatched_zabbix_hosts(c, [n for n in guests if n in skipped], group_hosts)
    if loose:
        print(f"  WARNING: Zabbix host(s) {', '.join(loose)} match no inventory host and stay unmuted: a group window "
              "covers them (--groups, or zabbix.site_groups for a standalone node)")
    if not found and not group_rows:
        print("No managed Zabbix host among them: no maintenance window opened.")
        return 0
    now = int(time.time())
    till = now + int(hours * 3600)
    # an open window of that name (also one that settles after its gate) keeps its hosts, so none starts alerting in
    # the middle of its work; an ended one mutes nothing any more: its old hosts don't come back (GitHub issue #365)
    kept = existing if existing and int(existing.get("active_till") or 0) > now else {}
    hostids = sorted({zh["hostid"] for zh in found.values()} | {h["hostid"] for h in kept.get("hosts") or []})
    groupids = sorted({r["groupid"] for r in group_rows} | {g["groupid"] for g in kept.get("hostgroups") or []})
    params = {"name": name, "maintenance_type": 0, **window_times(now - 60, till),
              "description": "Opened by homelab-manager for a patch run; ends by itself.",
              "hosts": [{"hostid": h} for h in hostids]}
    if groupids or existing:                # an update without the key would keep the ended window's groups
        params["groups"] = [{"groupid": g} for g in groupids]
    if existing:
        c.call("maintenance.update", {"maintenanceid": existing["maintenanceid"], **params})
    else:
        c.call("maintenance.create", params)
    covered = len(set(hostids) | group_hosts)
    print(f"Maintenance window {name!r} open for {covered} host(s) until "
          f"{time.strftime('%H:%M', time.localtime(till))}: {', '.join(sorted(found)) or '-'}"
          + (f"; groups {', '.join(r['name'] for r in group_rows)} ({len(group_hosts)} host(s))" if group_rows else ""))
    return 0


def cmd_gate(a, cfg) -> int:
    """pre: refuse when the hosts have open, unacknowledged problems at --min or above (patching would hide an
    outage; an acknowledged one is known and passes).
    post: wait up to --settle seconds until every host's agent is available and no problem at --min or above
    started since --since. Lower ones that started since then and are still open are listed, not waited for: they
    alert when they outlast the maintenance window (GitHub issue #365)."""
    c = zbxlib.connect(cfg, "ro")
    z = zbxlib.settings(cfg)
    floor = zbxlib.severity_level(a.min or z.get("patch_gate_severity") or "high")
    deadline = time.time() + (a.settle if a.phase == "post" else 0)
    while True:
        why: dict[str, str] = {}
        found, skipped = managed_hosts(c, cfg, a.hosts, why)
        ids = {zh["hostid"]: n for n, zh in found.items()}
        every = zbxlib.read_problems(c, list(ids))
        probs = [p for p in every if zbxlib.severity_level(p["severity"]) >= floor
                 and (not p["acknowledged"] if a.phase == "pre" else p["since"] >= int(a.since or 0))]
        line = lambda p: f"{', '.join(ids[i] for i in p['hostids'] if i in ids)}: {p['severity']} {p['name']}"
        bad = [line(p) for p in probs]
        down = []
        if a.phase == "post":
            fresh = {h["hostid"]: h for h in zbxlib.read_hosts(c) if h["hostid"] in ids}
            down = [ids[i] for i, h in fresh.items() if zbxlib.agent_availability(h) == "unavailable"]
        if not bad and not down:
            note = (" (not managed Zabbix hosts: " + ", ".join(f"{n}: {why.get(n, 'not matched')}" for n in skipped)
                    + ")") if skipped else ""
            print(f"Zabbix gate {a.phase}: OK for {len(found)} host(s){note}")
            low = [line(p) for p in every if a.phase == "post" and a.since and p["since"] >= int(a.since)
                   and zbxlib.severity_level(p["severity"]) < floor]
            if low:
                print(f"Still open below {zbxlib.severity_name(floor)}, started since the patching (not waited for):\n  "
                      + "\n  ".join(low))
            return 0
        if time.time() >= deadline:
            break
        time.sleep(min(15, max(1, deadline - time.time())))
    sev = zbxlib.severity_name(floor)
    if bad:
        print(("Open problems at " if a.phase == "pre" else "New problems at ") + f"{sev} or above:\n  "
              + "\n  ".join(bad), file=sys.stderr)
    if down:
        print("Agent not available again: " + ", ".join(down), file=sys.stderr)
    print("Stopped: " + ("fix or acknowledge them first, or run with -e zabbix_gate=ignore after the user's yes."
                         if a.phase == "pre" else "check the hosts before the next batch."), file=sys.stderr)
    return 1


def cmd_ack(a, cfg) -> int:
    c = zbxlib.connect(cfg, "rw")
    why: dict[str, str] = {}
    found, skipped = managed_hosts(c, cfg, [a.host], why)
    if skipped:
        raise hmlib.ConfigError(f"{a.host} is not a managed Zabbix host ({why.get(a.host, 'not matched')}): its "
                                "problems are not acknowledged here")
    zh = next(iter(found.values()))         # a short name resolves to the full name it stands for
    floor = zbxlib.severity_level(a.min)
    probs = [p for p in zbxlib.read_problems(c, [zh["hostid"]]) if zbxlib.severity_level(p["severity"]) >= floor
             and not (p["acknowledged"] and not a.close)]
    if not probs:
        print(f"No open problem to acknowledge on {a.host}.")
        return 0
    msg = ("homelab-manager: " + a.message + (f" ({a.commit})" if a.commit else ""))[:2048]
    closable = [p["eventid"] for p in probs if p["manual_close"]] if a.close else []
    rest = [p["eventid"] for p in probs if p["eventid"] not in closable]
    if closable:
        c.call("event.acknowledge", {"eventids": closable, "action": 1 | 2 | 4, "message": msg})
    if rest:
        c.call("event.acknowledge", {"eventids": rest, "action": 2 | 4, "message": msg})
    print(f"Acknowledged {len(probs)} problem(s) on {a.host}" + (f", closed {len(closable)}" if closable else "")
          + (f"; {len(rest)} can't be closed by hand (their trigger doesn't allow it)" if a.close and rest else "")
          + ":\n  " + "\n  ".join(f"{p['severity']} {p['name']}" for p in probs))
    return 0


def add_parsers(sub):
    p = sub.add_parser("maintenance")
    p.add_argument("action", choices=["list", "start", "stop", "prune"])
    p.add_argument("--hosts", nargs="*")
    p.add_argument("--guests-of")
    p.add_argument("--groups", nargs="*", help="host groups (and every group under each) in managed_scope.host_groups")
    p.add_argument("--hours", type=float)
    p.add_argument("--older-than", type=float, help="prune: only windows that ended more than this many days ago "
                                                    "(default 1; 0 = every ended window)")
    p.add_argument("--apply", action="store_true", help="prune: delete (default: only list)")
    p.add_argument("--name", help="the window's name; `homelab-manager ` is added unless it starts with it, so the "
                                  "name as `list` shows it works too")
    p.add_argument("--settle-minutes", nargs="?", const="config", metavar="M",
                   help="stop: end the window M minutes from now instead of at once (without M: "
                        f"zabbix.maintenance_settle_minutes, default {SETTLE_MINUTES}; 0 = at once)")
    p = sub.add_parser("gate")
    p.add_argument("--phase", choices=["pre", "post"], required=True)
    p.add_argument("--hosts", nargs="+", required=True)
    p.add_argument("--min")
    p.add_argument("--since", type=int)
    p.add_argument("--settle", type=int, default=600)
    p = sub.add_parser("ack")
    p.add_argument("host")
    p.add_argument("--message", required=True)
    p.add_argument("--commit")
    p.add_argument("--close", action="store_true")
    p.add_argument("--min", default="information")


HANDLERS = {"maintenance": cmd_maintenance, "gate": cmd_gate, "ack": cmd_ack}
