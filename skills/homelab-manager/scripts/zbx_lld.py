"""Low-level discovery (LLD) timing: when a changed macro takes effect, and running a check now (GitHub issue #363).

    zabbix_api.py execute-now <host> <key> [--wait 60]     # an item or LLD rule of a managed host (rw token)

An LLD rule applies its filter only to a value that gets through preprocessing. With "Discard unchanged with
heartbeat" an unchanged list is dropped until the heartbeat is over, also when the check is run by hand, so a changed
filter macro waits up to heartbeat + interval. plan and apply say so for every macro they change (`macro_notes`).
Zabbix has no "last processed" time for a rule, so only that upper bound is known.
"""
from __future__ import annotations

import json
import re
import sys
import time

import hmlib
import zbxlib

DEPENDENT = "18"
HEARTBEAT, UNCHANGED = "20", "19"       # preprocessing steps: discard unchanged with heartbeat / discard unchanged
# item types the server never polls itself, so "Execute now" can't run them
NOT_RUNNABLE = {"2": "a trapper item (values are sent to Zabbix)", "7": "an active agent check (the agent sends it)",
                "9": "a web scenario item", "17": "an SNMP trap item"}
_TIME = re.compile(r"^(\d+)([smhdw]?)$")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
RETRY_AFTER = 20        # the server runs the check with its cached configuration (reloaded every 10 s by default)
CHAIN_MAX = 10


def seconds(value) -> int | None:
    """A Zabbix time ("6h", "90") in seconds; None for a macro, custom intervals or 0."""
    m = _TIME.match(str(value or "").strip())
    return (int(m.group(1)) * _UNITS[m.group(2)] or None) if m else None


def span(sec: int) -> str:
    """25200 → 7h, 5400 → 1h 30m."""
    parts = []
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if sec >= n:
            parts.append(f"{sec // n}{unit}")
            sec %= n
    return " ".join(parts) or "0s"


# --------------------------------------------------------------------------- timing of a rule or item

FIELDS = ["itemid", "hostid", "name", "key_", "type", "delay", "status", "state", "error", "master_itemid"]
STEPS = ["type", "params"]


def read_masters(c: zbxlib.Client, rows: list[dict]) -> dict[str, dict]:
    """{itemid: item} of every master item the rows depend on, up to the top."""
    have: dict[str, dict] = {}
    need = {str(r["master_itemid"]) for r in rows if str(r.get("type")) == DEPENDENT}
    for _ in range(CHAIN_MAX):
        if not need:
            break
        got = c.call("item.get", {"output": FIELDS, "itemids": sorted(need), "selectPreprocessing": STEPS}) or []
        have.update({str(i["itemid"]): i for i in got})
        need = {str(i["master_itemid"]) for i in got if str(i.get("type")) == DEPENDENT} - set(have)
    return have


def chain(row: dict, masters: dict[str, dict]) -> list[dict]:
    """The row and its master items, the polled one last."""
    out = [row]
    while str(out[-1].get("type")) == DEPENDENT and len(out) <= CHAIN_MAX:
        m = masters.get(str(out[-1].get("master_itemid")))
        if m is None:
            break
        out.append(m)
    return out


def timing(links: list[dict]) -> dict:
    """{every, beats, unchanged, bound}: the polled item's interval, the heartbeats a value has to pass (the rule's
    and its masters'), whether a step drops unchanged values for good, and the longest wait in seconds (None when a
    macro, custom intervals or such a step make it unknown)."""
    steps = [p for r in links for p in r.get("preprocessing") or []]
    beats = [str(p.get("params") or "").split("\n")[0] for p in steps if str(p.get("type")) == HEARTBEAT]
    unchanged = any(str(p.get("type")) == UNCHANGED for p in steps)
    every = str(links[-1].get("delay") or "")
    parts = [seconds(every)] + [seconds(b) for b in beats]
    return {"every": every, "beats": beats, "unchanged": unchanged,
            "bound": None if unchanged or None in parts else sum(parts)}


def timing_text(t: dict) -> str:
    if t["unchanged"]:
        return "only once the discovered list changes (an unchanged one is always discarded)"
    text = (f"at the latest in {span(t['bound'])}" if t["bound"] else "at its next accepted run") + \
           f" (checked every {hmlib.clean(t['every'], 60) or '?'}"
    if t["beats"]:
        text += f"; an unchanged list is discarded for {' + '.join(hmlib.clean(b, 60) for b in t['beats'])}"
    return text + ")"


# --------------------------------------------------------------------------- the note of plan and apply

def macro_base(macro: str) -> str:
    """{$X:"ctx"} and {$X} → {$X"""
    return re.split(r"[:}]", macro, maxsplit=1)[0]


def uses(rule: dict, macro: str) -> bool:
    """Is the macro (with any context) in the rule's filter or overrides?"""
    text = json.dumps([rule.get("filter"), rule.get("overrides")], ensure_ascii=False)
    return re.search(re.escape(macro_base(macro)) + r"[:}]", text) is not None


def linked_hosts(st: dict, template: str) -> list[dict]:
    """The hosts that get a template's macros, through nested templates too."""
    names, grew = {template}, True
    while grew:
        more = {n for n, t in (st.get("templates") or {}).items()
                if n not in names and names & {p.get("host") for p in t.get("parentTemplates") or []}}
        names |= more
        grew = bool(more)
    return [h for h in st.get("hosts") or [] if names & {t.get("host") for t in h.get("parentTemplates") or []}]


def macro_notes(c: zbxlib.Client, plan, st: dict) -> list[str]:
    """One line per macro this plan changes and LLD rule whose filter or overrides use it: when the change takes
    effect (GitHub issue #363). New hosts have no rule yet; global macros are not looked up."""
    todo: dict[tuple[str, str], list[dict]] = {}
    for kind, target, macro in plan.macro_changes:
        if kind == "template":        # a host's own macro wins over the template's
            hosts = [h for h in linked_hosts(st, target)
                     if macro not in {m.get("macro") for m in h.get("macros") or []}]
        else:
            hosts = [h for h in st.get("hosts") or [] if str(h["hostid"]) == target]
        hosts = [h for h in hosts if str(h.get("status")) == "0"]
        if hosts:
            todo[(kind + target, macro)] = hosts
    if not todo:
        return []
    names = {str(h["hostid"]): h["host"] for hosts in todo.values() for h in hosts}
    try:
        rules = c.call("discoveryrule.get", {"output": FIELDS, "hostids": sorted(names), "filter": {"status": "0"},
                                             "selectPreprocessing": STEPS, "selectFilter": "extend",
                                             "selectOverrides": "extend"}) or []
        hit = [r for r in rules if any(uses(r, macro) for _, macro in todo)]
        masters = read_masters(c, hit)
    except zbxlib.ZabbixError as e:
        return [f"LLD rules not read ({e}): a macro used in a discovery filter takes effect only at the rule's next "
                "accepted run"]
    out = []
    for (_, macro), hosts in todo.items():
        ids = {str(h["hostid"]) for h in hosts}
        groups: dict[tuple, set] = {}
        for r in hit:
            if str(r["hostid"]) in ids and uses(r, macro):
                t = timing(chain(r, masters))
                groups.setdefault((r["key_"], timing_text(t), bool(t["beats"] or t["unchanged"])),
                                  set()).add(str(r["hostid"]))
        for (key, text, held), on in sorted(groups.items()):
            first = sorted(names[i] for i in on)
            where = first[0] if len(first) == 1 else f"{len(first)} hosts"
            out.append(f"macro {macro} filters LLD rule {hmlib.clean(key, 120)} on {hmlib.clean(where, 128)}: takes "
                       f"effect {text}; execute-now " + ("can't shorten that while the list is the same" if held else
                                                         "applies it sooner"))
    return out


# --------------------------------------------------------------------------- execute-now

def find(c: zbxlib.Client, hostid: str, host: str, key: str) -> tuple[dict, bool]:
    """(the item or LLD rule with that key, is it a rule)."""
    q = {"hostids": [hostid], "selectPreprocessing": STEPS}
    rules = c.call("discoveryrule.get", {**q, "output": FIELDS, "filter": {"key_": [key]}}) or []
    if rules:
        return rules[0], True
    items = c.call("item.get", {**q, "output": FIELDS + ["lastclock", "lastns", "lastvalue", "units"],
                                "filter": {"key_": [key]}}) or []
    if items:
        return items[0], False
    near = [r["key_"] for m in ("discoveryrule.get", "item.get")
            for r in c.call(m, {"output": ["key_"], "hostids": [hostid], "search": {"key_": key.split("[")[0]},
                                "limit": 8}) or []]
    raise hmlib.ConfigError(f"no item or LLD rule with key {key!r} on {host}"
                            + (f"; similar keys: {', '.join(hmlib.clean(k, 120) for k in near)}" if near else ""))


def discovered(c: zbxlib.Client, rule: dict) -> dict[str, str]:
    """{key: state} of the items a rule discovered: active, disabled, or no longer discovered."""
    rows = c.call("item.get", {"output": ["itemid", "key_", "status"], "hostids": [rule["hostid"]],
                               "filter": {"flags": "4"}, "selectDiscoveryRule": ["itemid"],
                               "selectItemDiscovery": "extend"}) or []
    out = {}
    for r in rows:
        if str((r.get("discoveryRule") or {}).get("itemid")) != str(rule["itemid"]):
            continue
        d = r.get("itemDiscovery") or {}
        lost = str(d.get("status") or "0") == "1" or str(d.get("ts_delete") or "0") != "0"
        out[r["key_"]] = ("no longer discovered" if lost else "discovered") + \
                         (", disabled" if str(r.get("status")) == "1" else "")
    return out


def changes(before: dict[str, str], after: dict[str, str]) -> list[str]:
    out = [f"+ {k}: {after[k]}" for k in sorted(set(after) - set(before))]
    out += [f"- {k}: removed" for k in sorted(set(before) - set(after))]
    return out + [f"~ {k}: {before[k]} → {after[k]}" for k in sorted(set(before) & set(after))
                  if before[k] != after[k]]


def cmd_execute_now(a, cfg) -> int:
    import zbx_ops
    c = zbxlib.connect(cfg, "rw")
    why: dict[str, str] = {}
    found, skipped = zbx_ops.managed_hosts(c, cfg, [a.host], why)
    if skipped:
        raise hmlib.ConfigError(f"{a.host} is not a managed Zabbix host ({why.get(a.host, 'not matched')}): nothing "
                                "is run on it")
    zh = next(iter(found.values()))
    if str(zh.get("status")) != "0":
        raise hmlib.ConfigError(f"{zh['host']} is disabled in Zabbix: its checks don't run")
    row, is_rule = find(c, zh["hostid"], zh["host"], a.key)
    links = chain(row, read_masters(c, [row]))
    top, what = links[-1], "LLD rule" if is_rule else "item"
    for r in links:
        if str(r.get("status")) != "0":
            raise hmlib.ConfigError(f"{r['key_']} is disabled: it can't be run")
    if str(top.get("type")) == DEPENDENT:
        raise hmlib.ConfigError(f"the master item of {top['key_']} can't be read: nothing was run")
    if str(top.get("type")) in NOT_RUNNABLE:
        raise hmlib.ConfigError(f"{top['key_']} is {NOT_RUNNABLE[str(top['type'])]}: Zabbix can't run it on demand")
    t = timing(links)
    held = bool(t["beats"] or t["unchanged"])
    if top is not row:
        print(f"{row['key_']} depends on {top['key_']}: running that master item.")
    if held:
        print(f"Note: preprocessing discards an unchanged {'list' if is_rule else 'value'}, so this run may have no "
              "effect. " + (f"A changed macro takes effect {timing_text(t)}." if is_rule else
                            f"An unchanged value is stored again after {' + '.join(t['beats']) or 'a change'}."))
    before = discovered(c, row) if is_rule else (row.get("lastclock"), row.get("lastns"))
    task = [{"type": 6, "request": {"itemid": str(top["itemid"])}}]
    c.call("task.create", task)
    print(f"Requested a run of {what} {row['key_']} on {zh['host']}; waiting up to {a.wait} s for its result.",
          flush=True)
    start, again = time.time(), False
    while time.time() - start < a.wait:
        time.sleep(min(5, max(0.1, a.wait - (time.time() - start))))
        now, _ = find(c, zh["hostid"], zh["host"], a.key)
        if str(now.get("state")) == "1":
            print(f"{what} {row['key_']} is not supported: {hmlib.clean(now.get('error'), 300)}", file=sys.stderr)
            return 1
        if is_rule:
            diff = changes(before, discovered(c, row))
            if diff:
                print(f"The rule was processed: {len(diff)} discovered item(s) changed.")
                print("\n".join("  " + hmlib.clean(d, 300) for d in diff[:40])
                      + (f"\n  … and {len(diff) - 40} more" if len(diff) > 40 else ""))
                return 0
        elif (now.get("lastclock"), now.get("lastns")) != before:
            print(f"New value: {hmlib.clean(now.get('lastvalue'), 500)} {hmlib.clean(now.get('units'), 32) or ''}".rstrip())
            return 0
        if not again and time.time() - start >= RETRY_AFTER:
            c.call("task.create", task)      # the first run may have used the configuration from before an apply
            again = True
    if is_rule:
        print("No change seen in the discovered items: the list and filter give the same result as before"
              + (", or the run was discarded as unchanged." if held else ", or the run is not finished yet."))
    else:
        print("No new value seen: " + ("it was discarded as unchanged, or " if held else "") +
              "the run is not finished yet.")
    return 0


def add_parsers(sub):
    p = sub.add_parser("execute-now")
    p.add_argument("host")
    p.add_argument("key", help="the key of an item or LLD rule, as `get discoveryrule.get` or the frontend shows it")
    p.add_argument("--wait", type=int, default=60, help="seconds to wait for a visible result (default 60)")


HANDLERS = {"execute-now": cmd_execute_now}
