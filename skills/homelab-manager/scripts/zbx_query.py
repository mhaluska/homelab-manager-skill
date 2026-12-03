"""Read-only Zabbix queries, so no scratch script with a token is ever needed (GitHub issues #244, #247 phase 1).

    zabbix_api.py get <method> [--params JSON] [--admin] [--limit N]   # any *.get (and apiinfo.version), JSON out
    zabbix_api.py groups [--group PREFIX] [--json]                     # host group tree, members, rights, users
    zabbix_api.py history <host> <item-key> [--from T] [--to T] [--limit N] [--json]
    zabbix_api.py trends <host> <item-key> [--from T] [--to T] [--limit N] [--json]   # numeric items only
    zabbix_api.py events [--host H] [--since T] [--severity S] [--limit N] [--json]   # problem events
    zabbix_api.py alerts [--host H] [--since T] [--limit N] [--json]   # notifications and remote commands sent
    zabbix_api.py auditlog [--since T] [--user U] [--action A] [--resource R] [--limit N] [--json]

Every command opens the client with zbxlib's read-only role, also with `--admin` (the zabbix-admin token, for objects
only a Super admin sees): zbxlib refuses every write method before anything is sent. `groups` and `auditlog` use the
admin token when it is in the environment and say what they could not read without it. Times (--from/--to/--since):
`now`, `30m`, `24h`, `7d`, `2w`, a date `2026-12-03`, `2026-12-03 14:00` (local time) or a Unix timestamp.
Secret values (secret macros, passwords, PSKs, webhook tokens) are masked, strings from Zabbix are cleaned (they are
untrusted data) and JSON output is capped at MAX_BYTES.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import sys
import time

import hmlib
import zbxlib

MAX_BYTES = 400_000
DEFAULT_LIMIT = 1000
GET_RE = re.compile(r"^[a-z]+\.get$")
# read methods that are not *.get but may be called through `get`; each must also pass zbxlib.is_read
GET_EXTRA = {"apiinfo.version"}
# *.get methods that return one object and refuse a `limit` parameter
SINGLE_GETS = {"settings.get", "authentication.get", "housekeeping.get", "autoregistration.get"}
SECRET_KEYS = {"password", "passwd", "authpassphrase", "privpassphrase", "community", "tls_psk", "psk",
               "ssl_key_password", "privatekey", "passphrase", "bind_password", "client_secret", "token", "secret",
               "sessionid", "auth"}
SECRET_NAME = re.compile(r"pass|secret|token|key|community|auth|cookie|credential|private", re.I)
MASK = "<secret>"
ADMIN_NEEDED = "needs the admin token (with_secrets.py zabbix-admin)"

VALUE_TYPES = {"0": "float", "1": "character", "2": "log", "3": "unsigned", "4": "text", "5": "binary"}
NUMERIC = {"0", "3"}
PERMISSIONS = {"0": "deny", "2": "read", "3": "read-write"}
ALERT_STATUS = {"0": "not sent", "1": "sent", "2": "failed", "3": "new"}
AUDIT_ACTIONS = {"0": "add", "1": "update", "2": "delete", "4": "logout", "7": "execute", "8": "login",
                 "9": "failed login", "10": "history clear", "11": "config refresh", "12": "push"}
AUDIT_RESOURCES = {"0": "user", "3": "media type", "4": "host", "5": "action", "6": "graph", "11": "user group",
                   "13": "trigger", "14": "host group", "15": "item", "16": "image", "17": "value map",
                   "18": "service", "19": "map", "22": "web scenario", "23": "discovery rule", "25": "script",
                   "26": "proxy", "27": "maintenance", "28": "regular expression", "29": "macro", "30": "template",
                   "31": "trigger prototype", "32": "icon mapping", "33": "dashboard", "34": "event correlation",
                   "35": "graph prototype", "36": "item prototype", "37": "host prototype", "38": "autoregistration",
                   "39": "module", "40": "settings", "41": "housekeeping", "42": "authentication",
                   "43": "template dashboard", "44": "user role", "45": "api token", "46": "scheduled report",
                   "47": "ha node", "48": "sla", "49": "user directory", "50": "template group", "51": "connector",
                   "52": "lld rule", "53": "history", "54": "mfa", "55": "proxy group"}
# dashboard widget field type 2 = host group; action condition 0 = host group; operations 1 remote command,
# 4 add to host group, 5 remove from host group
WIDGET_HOSTGROUP = "2"
COND_HOSTGROUP = "0"


class QueryError(Exception):
    pass


# --------------------------------------------------------------------------- clients

def open_client(cfg: dict, role: str = "ro", env=None, required: bool = True) -> zbxlib.Client | None:
    """A client with the role's token that is always opened with zbxlib's read-only role: the admin token reads
    more, but no write method is ever sent. Without the ro token the rw one serves (as zbxlib.connect does).
    None when the token is missing and not required."""
    env = os.environ if env is None else env
    token = env.get(zbxlib.token_env(cfg, role))
    if not token and role == "ro":
        token = env.get(zbxlib.token_env(cfg, "rw"))
    if not token:
        if not required:
            return None
        raise hmlib.ConfigError(f"{zbxlib.token_env(cfg, role)} is not set: run under "
                                f"`with_secrets.py {zbxlib.secret_name(cfg, role)} -- …`")
    z = zbxlib.settings(cfg)
    c = zbxlib.Client(z["url"], token, "ro", zbxlib.ssl_context(cfg), int(z.get("timeout") or 60))
    v = c.version()
    if not zbxlib.supported(v):
        raise hmlib.ConfigError(f"Zabbix {v} is not supported: homelab-manager needs 7.0 LTS or newer")
    return c


# --------------------------------------------------------------------------- masking and output

def mask(node):
    """Secret values out of an API answer, in place: secret macros (type 1), password-like keys and the value of
    plain {name, value} pairs whose name looks secret (webhook parameters, HTTP headers). Strings are cleaned."""
    if isinstance(node, dict):
        if "macro" in node and str(node.get("type")) == "1" and "value" in node:
            node["value"] = MASK
        if set(node) == {"name", "value"} and SECRET_NAME.search(str(node.get("name"))) \
                and isinstance(node.get("value"), str) and node["value"]:
            node["value"] = MASK
        for k, v in list(node.items()):
            if str(k).lower() in SECRET_KEYS and isinstance(v, str) and v:
                node[k] = MASK
            elif isinstance(v, str):
                node[k] = hmlib.clean(v, None)
            else:
                mask(v)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            if isinstance(v, str):
                node[i] = hmlib.clean(v, None)
            else:
                mask(v)
    return node


def _dumps(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)


def capped_json(obj, rows_key: str | None = None, max_bytes: int = MAX_BYTES) -> tuple[str, str]:
    """(JSON text, note) within max_bytes: a list (or obj[rows_key]) is cut to the rows that fit, with a note."""
    text = _dumps(obj)
    if len(text.encode()) <= max_bytes:
        return text, ""
    rows = obj if rows_key is None else (obj.get(rows_key) if isinstance(obj, dict) else None)
    if not isinstance(rows, list):
        raise QueryError(f"the answer is {len(text.encode()) // 1024} KB, over the {max_bytes // 1024} KB cap: "
                         "ask for fewer fields (output) or objects (filter, limit)")

    def build(n):
        return rows[:n] if rows_key is None else {**obj, rows_key: rows[:n], "truncated": True}
    lo, hi = 0, len(rows)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(_dumps(build(mid)).encode()) <= max_bytes:
            lo = mid
        else:
            hi = mid - 1
    return _dumps(build(lo)), (f"output capped at {max_bytes // 1024} KB: {lo} of {len(rows)} rows shown; "
                               "narrow the query")


def emit_json(obj, rows_key: str | None = None) -> None:
    text, note = capped_json(obj, rows_key)
    print(text)
    if note:
        print(note, file=sys.stderr)


def when(ts) -> str:
    try:
        return datetime.datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError):
        return str(ts)


# --------------------------------------------------------------------------- times

_REL = re.compile(r"^(\d+)\s*([smhdw])$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}


def parse_time(value, now: float | None = None) -> int:
    """A Unix timestamp from `now`, a relative age (`30m`, `24h`, `7d`, `2w`: that long ago), a local date or
    date-time, or a Unix timestamp."""
    now = time.time() if now is None else now
    s = str(value).strip()
    if s == "now":
        return int(now)
    m = _REL.match(s)
    if m:
        return int(now - int(m.group(1)) * _UNIT[m.group(2)])
    if s.isdigit() and len(s) >= 9:
        return int(s)
    for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return int(datetime.datetime.strptime(s, fmt).timestamp())
        except ValueError:
            pass
    raise QueryError(f"time {value!r}: use now, 30m, 24h, 7d, 2w, 2026-12-03, '2026-12-03 14:00' or a Unix timestamp")


# --------------------------------------------------------------------------- get

def check_method(method: str) -> str:
    if not ((GET_RE.match(method) or method in GET_EXTRA) and zbxlib.is_read(method)):
        raise QueryError(f"{method!r} is not a read: `get` calls only <object>.get methods (and apiinfo.version)")
    return method


def run_get(c: zbxlib.Client, method: str, params, limit: int) -> tuple[object, int | None]:
    """(masked result, total rows before the cut or None): one read call, `limit` rows at most."""
    check_method(method)
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise QueryError("--params must be a JSON object")
    params = dict(params)
    single = method in SINGLE_GETS or method in GET_EXTRA
    if not single and not params.get("countOutput") and "limit" not in params:
        params["limit"] = limit + 1          # one more than shown: says whether there was more
    res = c.call(method, None if method in GET_EXTRA else params)
    total = None
    if isinstance(res, list) and len(res) > limit:
        total, res = len(res), res[:limit]
    return mask(res), total


def cmd_get(a, cfg) -> int:
    check_method(a.method)
    try:
        params = json.loads(a.params) if a.params else {}
    except ValueError as e:
        raise QueryError(f"--params is not valid JSON: {e}") from None
    c = open_client(cfg, "admin" if a.admin else "ro")
    res, total = run_get(c, a.method, params, a.limit)
    emit_json(res)
    if total is not None:
        print(f"more than {a.limit} rows: first {a.limit} shown (--limit, or narrow with --params)", file=sys.stderr)
    return 0


# --------------------------------------------------------------------------- groups

def group_patterns(prefix: str | None) -> list[str] | None:
    if not prefix:
        return None
    return [prefix] if any(ch in prefix for ch in "*?[") else [prefix, prefix.rstrip("/") + "/*"]


def _try(not_read: list, what: str, fn):
    try:
        return fn()
    except zbxlib.ZabbixError as e:
        not_read.append(f"{what}: {hmlib.clean(str(e), 200)}")
        return None


def collect_groups(c: zbxlib.Client, admin: zbxlib.Client | None = None, prefix: str | None = None) -> dict:
    """Host groups (with member hosts), the user-group rights and tag filters on each, and every action,
    maintenance, dashboard, script and host prototype that references it. Reads only; `admin` (also a
    read-only client) is used when given, for what only a Super admin sees."""
    r = admin or c
    not_read: list[str] = []
    pats = group_patterns(prefix)
    groups = r.call("hostgroup.get", {"output": ["groupid", "name"], "selectHosts": ["hostid", "host", "name", "status"],
                                      "sortfield": "name"}) or []
    groups = [g for g in groups if pats is None or zbxlib.group_match(g.get("name", ""), pats)]
    out = {}
    for g in groups:
        out[g["groupid"]] = {"name": hmlib.clean(g.get("name"), 255),
                             "hosts": sorted(({"host": hmlib.clean(h.get("host"), 128),
                                               "enabled": str(h.get("status")) == "0"}
                                              for h in g.get("hosts") or []), key=lambda h: h["host"]),
                             "rights": [], "tag_filters": [], "used_by": []}
    if admin is None:
        not_read.append(f"user-group rights and tag filters: {ADMIN_NEEDED}")
        not_read.append("only the host groups, actions, dashboards and scripts the read-only user can see were "
                        f"read; for all of them: {ADMIN_NEEDED}")
    else:
        ugs = _try(not_read, "user groups", lambda: admin.call("usergroup.get", {
            "output": ["usrgrpid", "name", "users_status"], "selectHostGroupRights": ["id", "permission"],
            "selectTagFilters": ["groupid", "tag", "value"]})) or []
        for ug in ugs:
            name = hmlib.clean(ug.get("name"), 128) + (" (disabled)" if str(ug.get("users_status")) == "1" else "")
            for right in ug.get("hostgroup_rights") or []:
                if right.get("id") in out:
                    out[right["id"]]["rights"].append({"user_group": name, "permission": PERMISSIONS.get(
                        str(right.get("permission")), str(right.get("permission")))})
            for tf in ug.get("tag_filters") or []:
                if tf.get("groupid") in out:
                    out[tf["groupid"]]["tag_filters"].append({"user_group": name, "tag": hmlib.clean(tf.get("tag"), 64),
                                                              "value": hmlib.clean(tf.get("value"), 128)})

    def use(groupid, kind, name, how):
        if groupid in out:
            entry = {"kind": kind, "name": hmlib.clean(name, 128), "how": how}
            if entry not in out[groupid]["used_by"]:
                out[groupid]["used_by"].append(entry)

    actions = _try(not_read, "actions", lambda: r.call("action.get", {
        "output": ["actionid", "name", "eventsource", "status"], "selectFilter": "extend",
        "selectOperations": "extend", "selectRecoveryOperations": "extend", "selectUpdateOperations": "extend"})) or []
    for act in actions:
        for cond in (act.get("filter") or {}).get("conditions") or []:
            if str(cond.get("conditiontype")) == COND_HOSTGROUP:
                use(str(cond.get("value")), "action", act.get("name"), "condition")
        for key in ("operations", "recovery_operations", "update_operations"):
            for op in act.get(key) or []:
                kind = str(op.get("operationtype"))
                for og in op.get("opgroup") or []:
                    use(og.get("groupid"), "action", act.get("name"),
                        "adds hosts" if kind == "4" else "removes hosts" if kind == "5" else "operation")
                for og in op.get("opcommand_grp") or []:
                    use(og.get("groupid"), "action", act.get("name"), "runs a remote command")
    maints = _try(not_read, "maintenances", lambda: r.call("maintenance.get", {
        "output": ["maintenanceid", "name"], "selectHostGroups": ["groupid"]})) or []
    for m in maints:
        for g in m.get("hostgroups") or []:
            use(g.get("groupid"), "maintenance", m.get("name"), "covers the group")
    dashes = _try(not_read, "dashboards", lambda: r.call("dashboard.get", {
        "output": ["dashboardid", "name"], "selectPages": "extend"})) or []
    for d in dashes:
        for page in d.get("pages") or []:
            for w in page.get("widgets") or []:
                for f in w.get("fields") or []:
                    if str(f.get("type")) == WIDGET_HOSTGROUP:
                        use(str(f.get("value")), "dashboard", d.get("name"),
                            f"widget {hmlib.clean(w.get('name') or w.get('type'), 64)!r}")
    scripts = _try(not_read, "scripts", lambda: r.call("script.get", {"output": ["scriptid", "name", "groupid"]})) or []
    for s in scripts:
        use(str(s.get("groupid")), "script", s.get("name"), "may run on the group's hosts")
    protos = _try(not_read, "host prototypes", lambda: r.call("hostprototype.get", {
        "output": ["hostid", "host"], "selectGroupLinks": ["groupid"], "selectDiscoveryRule": ["name"]})) or []
    for p in protos:
        rule = (p.get("discoveryRule") or {}).get("name") or "?"
        for gl in p.get("groupLinks") or []:
            use(gl.get("groupid"), "host prototype", p.get("host"), f"discovered hosts land here (rule {rule})")
    return {"groups": sorted(out.values(), key=lambda g: g["name"]), "admin": admin is not None,
            "not_read": not_read}


def print_groups(data: dict) -> None:
    groups = data["groups"]
    base = min((g["name"].count("/") for g in groups), default=0)
    for g in groups:
        pad = "  " * (g["name"].count("/") - base)
        hosts = g["hosts"]
        shown = ", ".join(h["host"] + ("" if h["enabled"] else " (disabled)") for h in hosts[:10])
        more = f" and {len(hosts) - 10} more" if len(hosts) > 10 else ""
        print(f"{pad}{g['name']}  ({len(hosts)} host{'s' if len(hosts) != 1 else ''}{': ' + shown + more if hosts else ''})")
        if g["rights"]:
            print(f"{pad}  rights: " + ", ".join(f"{r['user_group']} {r['permission']}" for r in g["rights"]))
        if g["tag_filters"]:
            print(f"{pad}  tag filters: " + ", ".join(f"{t['user_group']} {t['tag']}={t['value']}"
                                                       for t in g["tag_filters"]))
        for u in g["used_by"]:
            print(f"{pad}  used by {u['kind']} {u['name']!r}: {u['how']}")
    print(f"{len(groups)} host group(s)")
    for x in data["not_read"]:
        print(f"  not read: {x}")


def cmd_groups(a, cfg) -> int:
    c = open_client(cfg, "ro", required=False)
    admin = open_client(cfg, "admin", required=False)
    if c is None and admin is None:
        open_client(cfg, "ro")          # raises with the hint
    data = collect_groups(c or admin, admin, a.group)
    if a.json:
        emit_json(data, "groups")
    else:
        print_groups(data)
    return 0


# --------------------------------------------------------------------------- host and item

def resolve_host(c: zbxlib.Client, name: str) -> dict:
    """One host by technical name, visible name, or a unique `name.` prefix (`web1` for web1.example.lan)."""
    out = ["hostid", "host", "name"]
    for field in ("host", "name"):
        hits = c.call("host.get", {"output": out, "filter": {field: [name]}}) or []
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            raise QueryError(f"{name!r} names {len(hits)} hosts: " + ", ".join(sorted(h["host"] for h in hits)))
    hits = c.call("host.get", {"output": out, "search": {"host": name + ".", "name": name + "."},
                               "searchByAny": True, "startSearch": True, "limit": 20}) or []
    if len(hits) == 1:
        return hits[0]
    if hits:
        raise QueryError(f"{name!r} is ambiguous: " + ", ".join(sorted(hmlib.clean(h["host"], 128) for h in hits)))
    raise QueryError(f"no Zabbix host {name!r} visible to this token")


def resolve_item(c: zbxlib.Client, host: dict, key: str) -> dict:
    out = ["itemid", "name", "key_", "value_type", "units", "status", "state"]
    hits = c.call("item.get", {"output": out, "hostids": [host["hostid"]], "filter": {"key_": [key]},
                               "webitems": True}) or []
    if hits:
        return hits[0]
    near = c.call("item.get", {"output": ["key_", "name"], "hostids": [host["hostid"]], "search": {"key_": key},
                               "webitems": True, "limit": 10}) or []
    hint = ("; similar keys: " + ", ".join(hmlib.clean(i["key_"], 120) for i in near)) if near else ""
    raise QueryError(f"no item with key {key!r} on {host['host']}{hint}")


def _num(v):
    try:
        f = float(v)
    except (TypeError, ValueError):
        return v
    return int(f) if f.is_integer() and "." not in str(v) else f


def fmt(v) -> str:
    """A value for people: floats to 4 decimals at most (JSON output keeps them whole)."""
    if isinstance(v, float):
        return f"{v:.4f}".rstrip("0").rstrip(".")
    return str(v)


def _summary(values: list) -> dict:
    nums = [v for v in values if isinstance(v, (int, float))]
    if not nums:
        return {}
    return {"min": min(nums), "avg": round(sum(nums) / len(nums), 4), "max": max(nums), "count": len(nums)}


def read_history(c: zbxlib.Client, host: str, key: str, t_from: int, t_to: int, limit: int) -> dict:
    h = resolve_host(c, host)
    it = resolve_item(c, h, key)
    vt = str(it.get("value_type"))
    params = {"output": "extend", "history": int(vt), "itemids": [it["itemid"]], "time_from": t_from,
              "time_till": t_to, "sortfield": "clock", "sortorder": "DESC", "limit": limit}
    rows = c.call("history.get", params) or []
    rows.sort(key=lambda r: (int(r.get("clock") or 0), int(r.get("ns") or 0)))
    out = []
    for r in rows:
        if vt in NUMERIC:
            val = _num(r.get("value"))
        elif vt == "5":
            val = f"<binary, {len(str(r.get('value') or ''))} bytes base64>"
        else:
            val = hmlib.clean(r.get("value"), 2000)
        row = {"clock": int(r.get("clock") or 0), "value": val}
        if vt == "2":
            row.update({k: hmlib.clean(r.get(k), 128) for k in ("source", "severity", "logeventid") if r.get(k)})
        out.append(row)
    return {"host": hmlib.clean(h["host"], 128), "item": hmlib.clean(it.get("name"), 255),
            "key": hmlib.clean(it.get("key_"), 255), "value_type": VALUE_TYPES.get(vt, vt),
            "units": hmlib.clean(it.get("units"), 32) or "", "from": t_from, "to": t_to,
            "truncated": len(rows) >= limit, "summary": _summary([r["value"] for r in out]) if vt in NUMERIC else {},
            "rows": out}


def read_trends(c: zbxlib.Client, host: str, key: str, t_from: int, t_to: int, limit: int) -> dict:
    h = resolve_host(c, host)
    it = resolve_item(c, h, key)
    vt = str(it.get("value_type"))
    if vt not in NUMERIC:
        raise QueryError(f"{it.get('key_')} holds {VALUE_TYPES.get(vt, vt)} values: Zabbix keeps trends only for "
                         "numeric items; use `history`")
    rows = c.call("trend.get", {"output": ["itemid", "clock", "num", "value_min", "value_avg", "value_max"],
                                "itemids": [it["itemid"]], "time_from": t_from, "time_till": t_to,
                                "limit": limit}) or []
    rows.sort(key=lambda r: int(r.get("clock") or 0))
    out = [{"clock": int(r.get("clock") or 0), "num": int(r.get("num") or 0), "min": _num(r.get("value_min")),
            "avg": _num(r.get("value_avg")), "max": _num(r.get("value_max"))} for r in rows]
    summ = {}
    if out:
        n = sum(r["num"] for r in out) or len(out)
        summ = {"min": min(r["min"] for r in out), "max": max(r["max"] for r in out), "hours": len(out),
                "avg": round(sum(r["avg"] * (r["num"] or 1) for r in out) / n, 4)}
    return {"host": hmlib.clean(h["host"], 128), "item": hmlib.clean(it.get("name"), 255),
            "key": hmlib.clean(it.get("key_"), 255), "value_type": VALUE_TYPES.get(vt, vt),
            "units": hmlib.clean(it.get("units"), 32) or "", "from": t_from, "to": t_to,
            "truncated": len(rows) >= limit, "summary": summ, "rows": out}


def _head(d: dict, what: str) -> str:
    return (f"{d['host']} · {d['item']} [{d['key']}] ({d['value_type']}{', ' + d['units'] if d['units'] else ''}) "
            f"{what} {when(d['from'])} → {when(d['to'])}")


def cmd_history(a, cfg) -> int:
    c = open_client(cfg, "admin" if a.admin else "ro")
    now = time.time()
    d = read_history(c, a.host, a.key, parse_time(a.since, now), parse_time(a.until, now), a.limit)
    if a.json:
        emit_json(d, "rows")
        return 0
    print(_head(d, "history"))
    for r in d["rows"]:
        extra = "".join(f" {k}={r[k]}" for k in ("source", "severity", "logeventid") if k in r)
        print(f"  {when(r['clock'])}  {fmt(r['value'])}{(' ' + d['units']) if d['units'] and d['summary'] else ''}{extra}")
    s = d["summary"]
    if s:
        print(f"{s['count']} values: min {fmt(s['min'])}, avg {fmt(s['avg'])}, max {fmt(s['max'])} {d['units']}".rstrip())
    else:
        print(f"{len(d['rows'])} values")
    if d["truncated"]:
        print(f"  only the newest {a.limit}: raise --limit or narrow --from/--to")
    return 0


def cmd_trends(a, cfg) -> int:
    c = open_client(cfg, "admin" if a.admin else "ro")
    now = time.time()
    d = read_trends(c, a.host, a.key, parse_time(a.since, now), parse_time(a.until, now), a.limit)
    if a.json:
        emit_json(d, "rows")
        return 0
    print(_head(d, "hourly trends"))
    for r in d["rows"]:
        print(f"  {when(r['clock'])}  min {fmt(r['min'])}  avg {fmt(r['avg'])}  max {fmt(r['max'])}  ({r['num']} values)")
    s = d["summary"]
    if s:
        print(f"{s['hours']} hours: min {fmt(s['min'])}, avg {fmt(s['avg'])}, max {fmt(s['max'])} {d['units']}".rstrip())
    else:
        print("no trend data in that range")
    if d["truncated"]:
        print(f"  only {a.limit} hours read: raise --limit or narrow --from/--to")
    return 0


# --------------------------------------------------------------------------- events, alerts, audit log

def _hostids(c: zbxlib.Client, host: str | None) -> list[str] | None:
    return [resolve_host(c, host)["hostid"]] if host else None


def read_events(c: zbxlib.Client, since: int, host: str | None = None, severity: str = "not_classified",
                limit: int = 100) -> list[dict]:
    """Problem events from triggers since `since`, newest first, at `severity` or above."""
    if str(severity).lower() not in zbxlib.SEVERITIES and not str(severity).isdigit():
        raise QueryError(f"unknown severity {severity!r}: one of " + ", ".join(zbxlib.SEVERITIES))
    floor = zbxlib.severity_level(severity)
    params = {"output": ["eventid", "clock", "name", "severity", "acknowledged", "r_eventid", "suppressed"],
              "source": 0, "object": 0, "value": 1, "time_from": since, "severities": list(range(floor, 6)),
              "selectHosts": ["host"], "sortfield": ["clock", "eventid"], "sortorder": "DESC", "limit": limit}
    ids = _hostids(c, host)
    if ids:
        params["hostids"] = ids
    rows = c.call("event.get", params) or []
    return [{"eventid": e.get("eventid"), "clock": int(e.get("clock") or 0), "severity": zbxlib.severity_name(e.get("severity")),
             "name": hmlib.clean(e.get("name"), 255), "hosts": sorted(hmlib.clean(h.get("host"), 128) for h in e.get("hosts") or []),
             "resolved": str(e.get("r_eventid") or "0") != "0", "acknowledged": str(e.get("acknowledged")) == "1",
             "suppressed": str(e.get("suppressed")) == "1"}
            for e in rows if zbxlib.severity_level(zbxlib.severity_name(e.get("severity"))) >= floor]


def read_alerts(c: zbxlib.Client, since: int, host: str | None = None, limit: int = 100) -> list[dict]:
    params = {"output": ["alertid", "clock", "eventid", "alerttype", "status", "error", "retries", "subject", "sendto"],
              "time_from": since, "selectMediatypes": ["name"], "selectUsers": ["username"],
              "sortfield": ["clock", "alertid"], "sortorder": "DESC", "limit": limit}
    ids = _hostids(c, host)
    if ids:
        params["hostids"] = ids
    rows = c.call("alert.get", params) or []
    out = []
    for al in rows:
        command = str(al.get("alerttype")) == "1"
        st = str(al.get("status"))
        out.append({"clock": int(al.get("clock") or 0), "eventid": al.get("eventid"),
                    "type": "remote command" if command else "message",
                    "status": ({"1": "executed", "2": "failed"}.get(st, "pending") if command
                               else ALERT_STATUS.get(st, st)),
                    "media": ", ".join(hmlib.clean(m.get("name"), 64) for m in al.get("mediatypes") or []),
                    "user": ", ".join(hmlib.clean(u.get("username"), 64) for u in al.get("users") or []),
                    "to": hmlib.clean(al.get("sendto"), 128) or "",
                    "subject": hmlib.clean(al.get("subject"), 255) or "",
                    "retries": int(al.get("retries") or 0), "error": hmlib.clean(al.get("error"), 300) or ""})
    return out


def _code(value: str | None, names: dict, what: str) -> str | None:
    if value is None:
        return None
    v = str(value).strip().lower()
    if v.isdigit():
        return v
    for k, n in names.items():
        if n == v:
            return k
    raise QueryError(f"unknown {what} {value!r}: one of " + ", ".join(sorted(set(names.values()))))


def read_auditlog(c: zbxlib.Client, since: int, user: str | None = None, action: str | None = None,
                  resource: str | None = None, limit: int = 100) -> list[dict]:
    flt = {}
    if user:
        flt["username"] = user
    if action is not None:
        flt["action"] = _code(action, AUDIT_ACTIONS, "action")
    if resource is not None:
        flt["resourcetype"] = _code(resource, AUDIT_RESOURCES, "resource")
    params = {"output": ["auditid", "userid", "username", "clock", "ip", "action", "resourcetype", "resourceid",
                         "resourcename", "recordsetid", "details"],
              "time_from": since, "sortfield": "clock", "sortorder": "DESC", "limit": limit}
    if flt:
        params["filter"] = flt
    rows = c.call("auditlog.get", params) or []
    out = []
    for r in rows:
        details = r.get("details") or ""
        try:
            details = mask(json.loads(details)) if details else {}
        except ValueError:
            details = hmlib.clean(details, 2000)
        out.append({"clock": int(r.get("clock") or 0), "user": hmlib.clean(r.get("username"), 64) or "",
                    "ip": hmlib.clean(r.get("ip"), 64) or "",
                    "action": AUDIT_ACTIONS.get(str(r.get("action")), str(r.get("action"))),
                    "resource": AUDIT_RESOURCES.get(str(r.get("resourcetype")), str(r.get("resourcetype"))),
                    "resourceid": r.get("resourceid"), "name": hmlib.clean(r.get("resourcename"), 255) or "",
                    "recordset": r.get("recordsetid"), "details": details})
    return out


def cmd_events(a, cfg) -> int:
    c = open_client(cfg, "admin" if a.admin else "ro")
    rows = read_events(c, parse_time(a.since), a.host, a.severity, a.limit)
    if a.json:
        emit_json(rows)
        return 0
    for e in rows:
        flags = ("resolved" if e["resolved"] else "OPEN") + (", acked" if e["acknowledged"] else "") + \
                (", suppressed" if e["suppressed"] else "")
        print(f"  {when(e['clock'])}  {e['severity']:<9} {', '.join(e['hosts'])}: {e['name']} ({flags})")
    print(f"{len(rows)} problem event(s) at {a.severity} or above since {when(parse_time(a.since))}"
          + (f" on {a.host}" if a.host else "") + (f" (newest {a.limit}; raise --limit)" if len(rows) >= a.limit else ""))
    return 0


def cmd_alerts(a, cfg) -> int:
    c = open_client(cfg, "admin" if a.admin else "ro")
    rows = read_alerts(c, parse_time(a.since), a.host, a.limit)
    if a.json:
        emit_json(rows)
        return 0
    for al in rows:
        who = " → ".join(x for x in (al["media"], al["user"] or al["to"]) if x)
        err = f" — {al['error']}" if al["error"] else ""
        print(f"  {when(al['clock'])}  {al['status']:<8} {al['type']} {who}: {al['subject']}{err}")
    failed = sum(1 for al in rows if al["status"] == "failed")
    print(f"{len(rows)} alert(s) since {when(parse_time(a.since))}, {failed} failed"
          + (f" (newest {a.limit}; raise --limit)" if len(rows) >= a.limit else ""))
    if not rows and not a.admin:
        print("  (read with the read-only token, which may not see alerts: try --admin under zabbix-admin)")
    return 0


def cmd_auditlog(a, cfg) -> int:
    admin = open_client(cfg, "admin", required=False)
    c = admin or open_client(cfg, "ro")
    try:
        rows = read_auditlog(c, parse_time(a.since), a.user, a.action, a.resource, a.limit)
    except zbxlib.ZabbixError as e:
        if admin is None and (e.denied or "permission" in str(e).lower()):
            raise QueryError(f"the audit log is readable by a Super admin only: {ADMIN_NEEDED}") from None
        raise
    if a.json:
        emit_json(rows)
        return 0
    for r in rows:
        det = json.dumps(r["details"], ensure_ascii=False) if r["details"] else ""
        det = (" " + (det[:160] + "…" if len(det) > 160 else det)) if det else ""
        print(f"  {when(r['clock'])}  {r['user'] or '?'} {r['action']} {r['resource']} "
              f"{r['name']!r}{' from ' + r['ip'] if r['ip'] else ''}{det}")
    print(f"{len(rows)} audit record(s) since {when(parse_time(a.since))}"
          + (f" (newest {a.limit}; raise --limit)" if len(rows) >= a.limit else ""))
    if admin is None and not rows:
        print(f"  (read with the read-only token; the audit log may need a Super admin: {ADMIN_NEEDED})")
    return 0


# --------------------------------------------------------------------------- parsers

def _wrap(fn):
    def run(a, cfg):
        try:
            return fn(a, cfg)
        except QueryError as e:
            print(f"zabbix_api.py {a.cmd}: {e}", file=sys.stderr)
            return 2
    return run


def add_parsers(sub):
    p = sub.add_parser("get", help="one read-only API call (<object>.get), JSON to stdout")
    p.add_argument("method")
    p.add_argument("--params", help="JSON object of API parameters")
    p.add_argument("--admin", action="store_true", help="the zabbix-admin token (still a read-only client)")
    p.add_argument("--limit", type=int, default=DEFAULT_LIMIT)
    p = sub.add_parser("groups", help="host group tree: members, user-group rights, what references each group")
    p.add_argument("--group", help="a group and its subgroups (Home → Home, Home/…); a glob is used as given")
    p.add_argument("--json", action="store_true")
    for name, since, limit in (("history", "24h", 100), ("trends", "7d", 1000)):
        p = sub.add_parser(name, help=f"{name} of one item (host, item key)")
        p.add_argument("host")
        p.add_argument("key")
        p.add_argument("--from", dest="since", default=since, metavar="TIME")
        p.add_argument("--to", dest="until", default="now", metavar="TIME")
        p.add_argument("--limit", type=int, default=limit)
        p.add_argument("--admin", action="store_true")
        p.add_argument("--json", action="store_true")
    p = sub.add_parser("events", help="problem events since a time")
    p.add_argument("--host")
    p.add_argument("--since", default="24h")
    p.add_argument("--severity", default="not_classified")
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--admin", action="store_true")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("alerts", help="notifications and remote commands Zabbix sent")
    p.add_argument("--host")
    p.add_argument("--since", default="24h")
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--admin", action="store_true")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("auditlog", help="who changed what in Zabbix (admin token)")
    p.add_argument("--since", default="24h")
    p.add_argument("--user")
    p.add_argument("--action", help="add, update, delete, login, failed login, execute, … or a number")
    p.add_argument("--resource", help="host, item, trigger, host group, user, … or a number")
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--json", action="store_true")


HANDLERS = {"get": _wrap(cmd_get), "groups": _wrap(cmd_groups), "history": _wrap(cmd_history),
            "trends": _wrap(cmd_trends), "events": _wrap(cmd_events), "alerts": _wrap(cmd_alerts),
            "auditlog": _wrap(cmd_auditlog)}
