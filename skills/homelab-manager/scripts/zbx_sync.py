"""Monitoring config as data: zabbix/config.yaml → plan → apply (GitHub issues #168, #170, #171, #174).

    zabbix_api.py plan [--out zabbix/plan.json] [--admin] [--rotate-psk]
    zabbix_api.py apply zabbix/plan.json
    zabbix_api.py init-config [--dry-run] [--with KINDS|all] [--admin]
    zabbix_api.py format-objects [--dry-run]     # objects.<kind> written as one flow line → block style (offline)

Rules:
- Only what zabbix/config.yaml lists is managed. A key that is present is managed exactly (`templates:` is the full
  list of linked templates); a key left out is left alone. Objects not listed are never touched.
- Every write is inside zabbix.managed_scope: own host groups, matched hosts in scoped groups, templates in scoped
  template groups. Out-of-scope groups of a managed host are kept as they are.
- `plan` only reads (read-only token). `apply` (read-write token; admin token for global objects) re-reads the
  server, rebuilds the plan and refuses unless it is exactly the saved one; writes then go only to the ids that plan
  resolved. Secret values (`{secret: <name>}`) come from the environment with_secrets.py fills, never from a file.
- `objects.<kind>` (dashboards, maps, proxies, host-level items, access objects …; GitHub issue #247) go through
  zbx_objects.py, one engine driven by a spec table, with references written by name.
- Agent encryption (`encryption:`, `autoregistration:`; GitHub issue #230): the API never returns a PSK or its
  identity (write-only), so a plan compares only connect/accept. Identity and PSK are written with a new host, when
  connect or accept change, and with `plan --rotate-psk`.
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

import hmlib
import zbx_lld
import zbx_objects
import zbxlib

CONFIG = Path("zabbix") / "config.yaml"
PLAN = Path("zabbix") / "plan.json"
PLAN_VERSION = 1
HOST_KEYS = {"name", "groups", "templates", "tags", "macros", "inventory", "interfaces", "proxy", "status",
             "description", "unlink", "encryption"}
STATUS = {"enabled": "0", "disabled": "1", "decommissioned": "1"}
DECOM_TAG = "decommissioned"


def today() -> str:
    return datetime.date.today().isoformat()


# --------------------------------------------------------------------------- config

class PlanError(Exception):
    pass


def load_conf(root: Path) -> dict:
    data = zbxlib.load_yaml(Path(root) / CONFIG)
    if data is None:
        raise hmlib.ConfigError(f"No {CONFIG}: write it with `zabbix_api.py init-config` (from what the server has now) "
                                "or `zabbix_api.py propose` (drafts for unmonitored hosts).")
    if not isinstance(data, dict):
        raise hmlib.ConfigError(f"{CONFIG} must be a mapping")
    return data


def _merge(base: dict, extra: dict) -> dict:
    out = dict(base)
    for k, v in (extra or {}).items():
        if k in ("groups", "templates") and isinstance(v, list):
            out[k] = list(dict.fromkeys(list(out.get(k) or []) + v))
        elif isinstance(v, dict) and isinstance(out.get(k), dict) and k != "interfaces":
            out[k] = {**out[k], **v}
        else:
            out[k] = v
    return out


def host_entry(conf: dict, name: str, inv: dict) -> dict:
    """A host's desired state: defaults, then each profile whose Ansible group the host is in (in the order
    `profiles:` lists them), then the host's own entry. Lists (groups, templates) add up, maps merge."""
    out = dict(conf.get("defaults") or {})
    groups = set(inv.get("_groups_all") or inv.get("groups") or [])
    for g, prof in (conf.get("profiles") or {}).items():
        if g in groups:
            out = _merge(out, prof or {})
    out = _merge(out, (conf.get("hosts") or {}).get(name) or {})
    bad = set(out) - HOST_KEYS
    if bad:
        raise PlanError(f"hosts.{name}: unknown key(s) {', '.join(sorted(bad))} (allowed: {', '.join(sorted(HOST_KEYS))})")
    return out


def secret_env(cfg: dict, name: str) -> str:
    entry = hmlib.get(cfg, f"secrets.{name}")
    if not isinstance(entry, dict):
        raise PlanError(f"secret {name!r} is not defined under secrets: in homelab.yaml")
    if (entry.get("kind") or "env") != "env" or not entry.get("env"):
        raise PlanError(f"secret {name!r} must be kind env with an env name to be used in zabbix/config.yaml")
    return str(entry["env"])


def is_secret(v) -> bool:
    return isinstance(v, dict) and "secret" in v


# --------------------------------------------------------------------------- agent encryption (#230)

TLS_CONNECT = {"unencrypted": "1", "psk": "2"}       # host tls_connect; 4 (certificate) is not managed here
TLS_ACCEPT = {"unencrypted": 1, "psk": 2}            # host and autoregistration tls_accept: a bitmask
TLS_NAMES = {1: "unencrypted", 2: "psk", 4: "certificate"}
ENCRYPTION_KEYS = ("connect", "accept", "psk_identity", "psk_secret")


def tls_label(value, bitmask: bool = False) -> str:
    """unencrypted, psk, unencrypted+psk … for a tls_connect value or a tls_accept bitmask."""
    try:
        v = int(value or 1)
    except (TypeError, ValueError):
        return str(value)
    if not bitmask:
        return TLS_NAMES.get(v, str(v))
    return "+".join(TLS_NAMES[b] for b in (1, 2, 4) if v & b) or str(v)


def encryption_want(cfg: dict, where: str, e, host: bool = True) -> dict:
    """An `encryption:` entry (or `autoregistration:` with host=False, which has no connect) as API values:
    {"connect": "2" | None, "accept": "3" | None, "identity": …, "secret": …}. connect or accept left out is left
    alone (None), as every other key in config.yaml. psk_identity and psk_secret default to
    zabbix.agent.psk_identity / psk_secret in homelab.yaml, the pair the zabbix_agent2 role writes."""
    keys = ENCRYPTION_KEYS if host else ENCRYPTION_KEYS[1:]
    if not isinstance(e, dict):
        raise PlanError(f"{where}: a mapping ({', '.join(keys)})")
    bad = sorted(set(e) - set(keys))
    if bad:
        raise PlanError(f"{where}: unknown key(s) {', '.join(bad)} (allowed: {', '.join(keys)})")
    connect = None
    if "connect" in e:
        connect = TLS_CONNECT.get(str(e["connect"]).lower())
        if connect is None:
            raise PlanError(f"{where}: connect is unencrypted or psk (certificates stay in the Zabbix UI)")
    mask = None
    if "accept" in e:
        acc = e["accept"]
        acc = [str(a).lower() for a in ([acc] if isinstance(acc, str) else acc or [])]
        if not acc or any(a not in TLS_ACCEPT for a in acc):
            raise PlanError(f"{where}: accept is a list of unencrypted and/or psk")
        mask = 0
        for a in acc:
            mask |= TLS_ACCEPT[a]
    agent = hmlib.get(cfg, "zabbix.agent") or {}
    return {"connect": connect, "accept": None if mask is None else str(mask),
            "identity": str(e.get("psk_identity") or agent.get("psk_identity") or ""),
            "secret": str(e.get("psk_secret") or agent.get("psk_secret") or "")}


def uses_psk(connect: str, accept: str) -> bool:
    try:
        return str(connect) == "2" or bool(int(accept or 1) & 2)
    except ValueError:
        return False


def psk_params(cfg: dict, where: str, enc: dict) -> tuple[dict, str]:
    """tls_psk_identity and tls_psk for a write (the PSK as a secret reference, never its value), and the plan
    text for them."""
    if not enc["identity"] or not enc["secret"]:
        raise PlanError(f"{where}: PSK needs psk_identity and psk_secret (in the entry, or zabbix.agent.psk_identity "
                        "and zabbix.agent.psk_secret in homelab.yaml)")
    secret_env(cfg, enc["secret"])
    return ({"tls_psk_identity": enc["identity"], "tls_psk": {"$secret": enc["secret"]}},
            f"PSK identity {enc['identity']!r} and PSK (from secret {enc['secret']})")


def psk_ok(value) -> bool:
    """What Zabbix takes as a PSK: at least 32 hex digits."""
    v = str(value or "").strip()
    return len(v) >= 32 and all(ch in "0123456789abcdefABCDEF" for ch in v)


# --------------------------------------------------------------------------- server state

def read_state(c: zbxlib.Client, admin: zbxlib.Client | None = None) -> dict:
    st = {"version": c.version(), "_client": c, "_admin": admin}   # objects.<kind> read through these (#247)
    st["hostgroups"] = {g["name"]: g["groupid"] for g in c.call("hostgroup.get", {"output": ["groupid", "name"]}) or []}
    st["templategroups"] = {g["name"]: g["groupid"]
                            for g in c.call("templategroup.get", {"output": ["groupid", "name"]}) or []}
    st["templates"] = {}
    for t in c.call("template.get", {"output": ["templateid", "host", "name", "description"],
                                     "selectTemplateGroups": ["name"], "selectParentTemplates": ["templateid", "host"],
                                     "selectMacros": ["hostmacroid", "macro", "value", "type", "description"],
                                     "selectTags": ["tag", "value"]}) or []:
        st["templates"][t["host"]] = t
    st["hosts"] = zbxlib.read_hosts(c)
    st["proxies"] = {p["name"]: p["proxyid"] for p in c.call("proxy.get", {"output": ["proxyid", "name"]}) or []}
    # a host can't be deleted while it is the only member of a maintenance (GitHub issue #312)
    st["maintenances"] = c.call("maintenance.get", {"output": ["maintenanceid", "name"], "selectHosts": ["hostid"],
                                                    "selectHostGroups": ["groupid"]}) or []
    st["httptests"] = c.call("httptest.get", {"output": ["httptestid", "name", "hostid", "delay", "status"],
                                              "selectSteps": "extend", "selectTags": ["tag", "value"],
                                              "tags": [{"tag": zbxlib.MANAGED_TAG, "value": zbxlib.MANAGED_VALUE,
                                                        "operator": 1}]}) or []
    st["cert_items"] = c.call("item.get", {"output": ["itemid", "hostid", "key_", "name", "type", "master_itemid"],
                                           "tags": [{"tag": zbxlib.MANAGED_TAG, "value": zbxlib.MANAGED_VALUE,
                                                     "operator": 1}],
                                           "selectTriggers": ["triggerid", "description", "expression"]}) or []
    st["services"] = c.call("service.get", {"output": ["serviceid", "name", "algorithm", "sortorder", "description"],
                                            "selectChildren": ["serviceid", "name"], "selectTags": ["tag", "value"],
                                            "selectProblemTags": ["tag", "operator", "value"]}) or []
    st["slas"] = c.call("sla.get", {"output": ["slaid", "name", "slo", "period", "timezone", "status",
                                                "description"],
                                    "selectServiceTags": ["tag", "operator", "value"]}) or []
    if admin is not None:
        st["global_macros"] = {m["macro"]: m for m in admin.call("usermacro.get", {
            "globalmacro": True, "output": ["globalmacroid", "macro", "value", "type", "description"]}) or []}
        st["users"] = admin.call("user.get", {"output": ["username", "roleid"], "selectRole": ["name", "type"],
                                              "selectUsrgrps": ["name"]}) or []
        # user groups: only the settings objects.usergroup may change (GitHub issue #224)
        # and the rights new groups inherit (GitHub issue #245)
        st["usergroup"] = {g["name"]: g for g in admin.call("usergroup.get", {
            "output": ["usrgrpid", "name", "gui_access", "users_status"] + (["mfa_status", "mfaid"]
                                                                         if mfa_api(st["version"]) else []),
            "selectHostGroupRights": ["id", "permission"], "selectTemplateGroupRights": ["id", "permission"]}) or []}
        me = c.call("user.get", {"output": ["userid", "username"], "selectUsrgrps": ["name"],
                                 "selectRole": ["type"]}) or []
        st["api_users"] = me if len(me) == 1 else []     # an Admin-type user sees only itself
        st["mfa_methods"] = ({m["name"]: m["mfaid"] for m in admin.call("mfa.get", {"output": ["mfaid", "name"]}) or []}
                             if mfa_api(st["version"]) else None)
        # autoregistration TLS (GitHub issue #230): Super admin only; its PSK identity and PSK are write-only
        try:
            ar = admin.call("autoregistration.get", {"output": "extend"})
            st["autoregistration"] = ar if isinstance(ar, dict) else {}
        except zbxlib.ZabbixError as e:
            st["autoregistration"] = {"_error": str(e)}
    return st


# --------------------------------------------------------------------------- planning helpers

def tags_list(d: dict) -> list[dict]:
    return sorted(({"tag": str(k), "value": "" if v is None else str(v)} for k, v in (d or {}).items()),
                  key=lambda t: (t["tag"], t["value"]))


def norm_tags(tags) -> list[tuple[str, str]]:
    return sorted((str(t.get("tag")), str(t.get("value") or "")) for t in tags or [])


class Plan:
    def __init__(self):
        self.ops: list[dict] = []
        self.errors: list[str] = []
        self.notes: list[str] = []
        self.allowed: dict[str, set] = {}     # id kind → ids apply may write (defence in depth)
        # (host, its id | template, its name; macro) that change on what exists, for zbx_lld.macro_notes (#363)
        self.macro_changes: list[tuple[str, str, str]] = []
        self.wanted_hg: set[str] = set()      # groups config.yaml wants that this plan couldn't create (an error
        self.wanted_tg: set[str] = set()      # says why): not reported again as missing for each host

    def add(self, kind: str, action: str, target: str, method: str, params, changes: list[str],
            destructive: bool = False, admin: bool = False, **extra):
        """extra (objects.<kind>, GitHub issue #247): idkind = the kind whose ids the op names, ref = [ref kind,
        name, host] a create registers for later references, secret_to = where a new token's value goes."""
        self.ops.append({"kind": kind, "action": action, "target": target, "method": method, "params": params,
                         "changes": changes, "destructive": destructive, "admin": admin, **extra})

    def allow(self, what: str, ident):
        if ident:
            self.allowed.setdefault(what, set()).add(str(ident))

    def counts(self) -> dict:
        out = {"create": 0, "update": 0, "delete": 0}
        for o in self.ops:
            out[o["action"]] = out.get(o["action"], 0) + 1
        return out


def macro_ops(plan: Plan, kind: str, target: str, owner_ref: dict, actual: list[dict], desired: dict):
    """Per-macro usermacro.create/update/delete for a host or template (owner_ref = {"$host": …}/{"$template": …})."""
    have = {m["macro"]: m for m in actual or []}
    known = owner_ref.get("$hostid") or owner_ref.get("$template")      # a host this plan creates has no rules yet

    def changed(macro: str):
        if known:
            plan.macro_changes.append((kind, str(known), macro))
    for macro, want in sorted((desired or {}).items()):
        secret = is_secret(want)
        wtype = "1" if secret else str((want or {}).get("type", "0")) if isinstance(want, dict) else "0"
        wval = {"$secret": want["secret"]} if secret else (str(want.get("value", "")) if isinstance(want, dict)
                                                           else str(want))
        wdesc = str(want.get("description", "")) if isinstance(want, dict) else ""
        cur = have.get(macro)
        if cur is None:
            plan.add(kind, "create", target, "usermacro.create",
                     {"hostid": owner_ref, "macro": macro, "value": wval, "type": wtype, "description": wdesc},
                     [f"macro {macro} +" + (" (secret)" if secret else f" = {wval}")])
            changed(macro)
            continue
        diff = []
        if str(cur.get("type", "0")) != wtype:
            diff.append("type")
        if not secret and str(cur.get("value", "")) != wval:
            diff.append(f"value {cur.get('value', '')!r} → {wval!r}")
        if secret and isinstance(want, dict) and want.get("rotate"):
            diff.append("secret value (rotate)")
        if str(cur.get("description") or "") != wdesc:
            diff.append("description")
        if diff:
            plan.allow("hostmacro", cur.get("hostmacroid"))
            plan.add(kind, "update", target, "usermacro.update",
                     {"hostmacroid": cur.get("hostmacroid"), "value": wval, "type": wtype, "description": wdesc},
                     [f"macro {macro}: " + ", ".join(diff)])
            if diff != ["description"]:
                changed(macro)
    for macro in sorted(set(have) - set(desired or {})):
        plan.allow("hostmacro", have[macro].get("hostmacroid"))
        plan.add(kind, "delete", target, "usermacro.delete", [have[macro].get("hostmacroid")],
                 [f"macro {macro} -"], destructive=True)
        changed(macro)


# --------------------------------------------------------------------------- groups and their rights (#245)

PERMISSIONS = {"deny": "0", "read": "2", "read-only": "2", "ro": "2", "read-write": "3", "rw": "3"}
PERMISSION_NAMES = {"0": "deny", "2": "read", "3": "read-write"}
GROUP_KINDS = {"hostgroup": ("host_groups", "hostgroups", "hostgroup_rights", "host group"),
               "templategroup": ("template_groups", "templategroups", "templategroup_rights", "template group")}


def group_entries(plan: Plan, key: str, entries) -> list[tuple[str, object]]:
    """`host_groups:` / `template_groups:` entries as (name, rights): a plain name inherits (rights None), a mapping
    {name, rights} sets them: `rights: none` skips inheritance, `rights: {<user group>: read-write | read | deny}`
    sets them by hand."""
    out = []
    for e in entries or []:
        if not isinstance(e, dict):
            out.append((str(e), None))
            continue
        name, rights = e.get("name"), e.get("rights")
        if not name or set(e) - {"name", "rights"}:
            plan.errors.append(f"{key}: an entry is a group name or {{name, rights}} ({e})")
            continue
        if isinstance(rights, dict):
            bad = [f"{g}: {v}" for g, v in rights.items() if str(v).lower() not in PERMISSIONS]
            if bad:
                plan.errors.append(f"{key}.{name}: rights {', '.join(bad)} (read-write, read or deny)")
                continue
        elif rights is not None and str(rights).lower() != "none":
            plan.errors.append(f"{key}.{name}: rights is none or {{<user group>: read-write | read | deny}}")
            continue
        out.append((str(name), rights if isinstance(rights, dict) else "none" if rights is not None else None))
    return out


def group_names(entries) -> list[str]:
    """The names of `host_groups:` / `template_groups:` entries (plain names or {name, rights})."""
    return [str(e.get("name") if isinstance(e, dict) else e) for e in entries or []]


def parents(name: str) -> list[str]:
    """A/B/C → [A/B, A]: the nearest parent first."""
    parts = name.split("/")
    return ["/".join(parts[:i]) for i in range(len(parts) - 1, 0, -1)]


def plan_groups(plan: Plan, conf: dict, st: dict, scope: zbxlib.Scope, admin: bool):
    """Create the host and template groups config.yaml lists (admin token: Super admin only since Zabbix 6.2) and
    give every new group the rights its user groups need (GitHub issue #245): a new subgroup gets, for each user
    group, the right that group has on the nearest existing parent (A/B/New from A/B, else A). Siblings are never
    touched (no hostgroup.propagate). A new top-level group has no parent: the plan warns when the skill's own API
    users would have no right on it. `rights:` on the entry sets them by hand, `rights: none` skips this."""
    ugroups = st.get("usergroup") or {}
    adds: dict[str, dict[str, list]] = {}      # user group → rights key → [(group, permission)]
    for kind, (key, stkey, rkey, label) in GROUP_KINDS.items():
        ok = scope.own_group if kind == "hostgroup" else scope.template_group
        new = []
        for g, rights in group_entries(plan, key, conf.get(key)):
            if not ok(g):
                plan.errors.append(f"{key}: {g!r} is outside managed_scope.{key}")
            elif g not in st[stkey]:
                new.append((g, rights))
        if new and not admin:
            for g, _ in new:
                (plan.wanted_hg if kind == "hostgroup" else plan.wanted_tg).add(g)
                plan.errors.append(f"creating {label} {g} needs the admin token (Super admin only since Zabbix 6.2): "
                                   f"`plan --admin` under `with_secrets.py {zbxlib.DEFAULT_SECRETS['ro']} "
                                   f"{zbxlib.DEFAULT_SECRETS['admin']}`")
            continue
        planned: dict[str, dict[str, str]] = {}    # new group → {user group: permission}
        for g, rights in sorted(new, key=lambda x: (x[0].count("/"), x[0])):
            plan.add(kind, "create", g, f"{kind}.create", {"name": g}, [f"+ {label}"], admin=True)
            planned[g] = {}
            if rights == "none":
                continue
            if isinstance(rights, dict):
                unknown = [u for u in rights if u not in ugroups]
                if unknown:
                    plan.errors.append(f"{key}.{g}: no user group {', '.join(map(repr, unknown))}")
                    continue
                planned[g] = {u: PERMISSIONS[str(p).lower()] for u, p in rights.items()}
            else:
                parent = next((p for p in parents(g) if p in st[stkey] or p in planned), None)
                if parent is None:
                    own = own_api_groups(st)
                    plan.notes.append(f"{label} {g}: a new top-level group inherits no rights"
                                      + (f"; the skill's API user group(s) {', '.join(sorted(own))} get none on it, "
                                         "so hosts moved there become invisible to them" if own else "")
                                      + f": set them with `rights:` on its {key} entry")
                    continue
                if parent in planned:
                    planned[g] = dict(planned[parent])
                else:
                    pid = str(st[stkey][parent])
                    planned[g] = {u: str(r.get("permission")) for u, ug in ugroups.items()
                                  for r in ug.get(rkey) or [] if str(r.get("id")) == pid}
            for u, perm in sorted(planned[g].items()):
                adds.setdefault(u, {}).setdefault(rkey, []).append((g, perm))
    for u, by_key in sorted(adds.items()):
        ug = ugroups[u]
        params, changes = {"usrgrpid": ug["usrgrpid"]}, []
        for rkey, new in sorted(by_key.items()):
            cur = sorted(({"id": str(r["id"]), "permission": str(r["permission"])} for r in ug.get(rkey) or []),
                         key=lambda r: (len(r["id"]), r["id"]))
            kind = "hostgroup" if rkey == "hostgroup_rights" else "templategroup"
            params[rkey] = cur + [{"id": {"$ref": kind, "name": g}, "permission": p} for g, p in new]
            changes += [f"+ {PERMISSION_NAMES.get(p, p)} on {g}" for g, p in new]
        plan.allow("usergroup", ug["usrgrpid"])
        plan.add("usergroup", "update", u, "usergroup.update", params, [f"~ usergroup {u}: " + "; ".join(changes)],
                 admin=True)


def own_api_groups(st: dict) -> set[str]:
    """User groups of the skill's own API user (the read token's user, or the write token's at apply) unless it is
    a Super admin, who sees every group anyway."""
    out = set()
    for u in st.get("api_users") or []:
        if str((u.get("role") or {}).get("type")) == "3":
            continue
        out |= {g.get("name") for g in u.get("usrgrps") or [] if g.get("name")}
    return out


# --------------------------------------------------------------------------- the plan

def build_plan(cfg: dict, conf: dict, st: dict, inv: dict[str, dict], admin: bool = False,
               rotate_psk: bool = False) -> Plan:
    z = zbxlib.settings(cfg)
    scope = zbxlib.Scope(z)
    plan = Plan()
    if scope.empty:
        plan.errors.append("zabbix.managed_scope has no host groups: set the groups the skill may manage first")
        return plan
    domain = hmlib.get(cfg, "site.domain") or ""

    # host groups and template groups: Super admin only since Zabbix 6.2 (GitHub issue #245), then the rights the
    # new groups inherit, before the hosts and templates that move into them
    plan_groups(plan, conf, st, scope, admin)
    planned_hg = set(st["hostgroups"]) | {o["target"] for o in plan.ops if o["kind"] == "hostgroup"} | plan.wanted_hg
    planned_tg = set(st["templategroups"]) | {o["target"] for o in plan.ops if o["kind"] == "templategroup"} \
        | plan.wanted_tg

    # wrapper templates
    wrappers = conf.get("wrappers") or {}
    for name, w in sorted(wrappers.items()):
        w = w or {}
        grp = w.get("group")
        if not grp or not scope.template_group(grp):
            plan.errors.append(f"wrappers.{name}: group {grp!r} must be in managed_scope.template_groups")
            continue
        if grp not in planned_tg:
            plan.errors.append(f"wrappers.{name}: template group {grp!r} doesn't exist (add it to template_groups)")
            continue
        links = list(w.get("links") or [])
        missing = [t for t in links if t not in st["templates"] and t not in wrappers]
        if missing:
            plan.errors.append(f"wrappers.{name}: linked template(s) not on the server: {', '.join(missing)} "
                               "(import them first: zabbix_api.py template-fetch / template-import)")
            continue
        cur = st["templates"].get(name)
        tags = tags_list({**(w.get("tags") or {}), zbxlib.MANAGED_TAG: zbxlib.MANAGED_VALUE})
        ref = {"$template": name}
        if cur is None:
            plan.add("template", "create", name, "template.create",
                     {"host": name, "groups": [{"$templategroup": grp}], "templates": [{"$template": t} for t in links],
                      "tags": tags, "description": str(w.get("description", ""))},
                     [f"+ wrapper in {grp}"] + ([f"links {', '.join(links)}"] if links else []))
            macro_ops(plan, "template", name, ref, [], w.get("macros"))
            continue
        cur_groups = [g["name"] for g in cur.get("templategroups") or []]
        if not any(scope.template_group(g) for g in cur_groups):
            plan.errors.append(f"wrappers.{name}: a template of that name exists outside managed_scope.template_groups "
                               f"({', '.join(cur_groups)}): not ours, pick another name")
            continue
        plan.allow("template", cur["templateid"])
        params, changes = {"templateid": cur["templateid"]}, []
        keep = [g for g in cur_groups if not scope.template_group(g)]
        if set(cur_groups) != set(keep + [grp]):
            params["groups"] = [{"$templategroup": g} for g in sorted(set(keep + [grp]))]
            changes.append(f"groups {', '.join(sorted(cur_groups))} → {', '.join(sorted(set(keep + [grp])))}")
        cur_links = [p["host"] for p in cur.get("parentTemplates") or []]
        if "links" in w and set(cur_links) != set(links):
            params["templates"] = [{"$template": t} for t in links]
            gone = sorted(set(cur_links) - set(links))
            if gone:
                params["templates_clear"] = [{"$template": t} for t in gone]
            changes.append("links " + " ".join([f"+{t}" for t in sorted(set(links) - set(cur_links))]
                                                + [f"-{t}" for t in gone]))
        if "tags" in w and norm_tags(cur.get("tags")) != norm_tags(tags):
            params["tags"] = tags
            changes.append("tags")
        if "description" in w and str(cur.get("description") or "") != str(w["description"]):
            params["description"] = str(w["description"])
            changes.append("description")
        if len(params) > 1:
            plan.add("template", "update", name, "template.update", params, changes,
                     destructive="templates_clear" in params)
        if "macros" in w:
            macro_ops(plan, "template", name, ref, cur.get("macros"), w.get("macros"))
    known_templates = set(st["templates"]) | set(wrappers)

    # hosts
    configured = conf.get("hosts") or {}
    match_inv = {n: inv.get(n, {}) for n in configured}
    m = zbxlib.match_hosts(z, match_inv, st["hosts"], domain)
    for a in m.ambiguous:
        plan.errors.append(f"hosts.{a['inventory']}: ambiguous ({a['why']}: {', '.join(a['candidates'])}) — set "
                           "zabbix_host_name for it")
    ambiguous = {a["inventory"] for a in m.ambiguous}
    proxies = st.get("proxies") or {}
    for name in sorted(configured):
        if name in ambiguous:
            continue
        try:
            want = host_entry(conf, name, inv.get(name, {}))
        except PlanError as e:
            plan.errors.append(str(e))
            continue
        if name not in inv and want.get("status") not in ("decommissioned", "disabled", "absent"):
            plan.notes.append(f"hosts.{name}: not in the Ansible inventory (decommission it: status: decommissioned)")
        bad_groups = [g for g in want.get("groups") or [] if not scope.host_group(g)]
        if bad_groups:
            plan.errors.append(f"hosts.{name}: group(s) outside managed_scope: {', '.join(bad_groups)}")
            continue
        missing_groups = [g for g in want.get("groups") or [] if g not in planned_hg]
        if missing_groups:
            plan.errors.append(f"hosts.{name}: host group(s) don't exist: {', '.join(missing_groups)} (add to host_groups)")
            continue
        missing_t = [t for t in want.get("templates") or [] if t not in known_templates]
        if missing_t:
            plan.errors.append(f"hosts.{name}: template(s) not on the server: {', '.join(missing_t)}")
            continue
        if want.get("proxy") and want["proxy"] not in proxies:
            plan.errors.append(f"hosts.{name}: proxy {want['proxy']!r} doesn't exist")
            continue
        zh = m.pairs.get(name)
        if zh is not None and not scope.host_managed(zh, True):
            plan.errors.append(f"hosts.{name}: the Zabbix host {zh['host']} is in no managed group "
                               f"({', '.join(zbxlib.host_group_names(zh)) or 'none'}): left alone")
            continue
        status = want.get("status", "enabled")
        if status not in (*STATUS, "absent"):
            plan.errors.append(f"hosts.{name}: status {status!r} (enabled, disabled, decommissioned or absent)")
            continue
        if zh is None:
            if status in ("absent", "decommissioned"):
                continue
            plan_new_host(plan, z, name, inv.get(name, {}), want, domain, cfg)
        else:
            plan_host_update(plan, scope, name, zh, want, status, st, cfg, rotate_psk)
    objects = conf.get("objects") if isinstance(conf.get("objects"), dict) else {}
    if not admin and (any(conf.get(k) for k in ("global_macros", "autoregistration"))
                      or (objects.get("usergroup") and not zbx_objects.manage_access(cfg))):
        plan.notes.append("global_macros / autoregistration / objects.usergroup: skipped — plan with --admin "
                          "(zabbix-admin token) to include them")

    plan_web(plan, conf, st, m, scope)
    plan_services(plan, conf, st)
    if admin:
        plan_admin(plan, conf, st, cfg, rotate_psk)
    if conf.get("objects"):
        # every other kind through one engine (GitHub issue #247); admin-token kinds only with --admin
        zbx_objects.plan_objects(plan, zbx_objects.Ctx(cfg, conf, st, inv, admin))
    return plan


def default_interfaces(inv: dict) -> list[dict]:
    ip = str(inv.get("ansible_host") or "")
    return [{"type": "agent", "ip": ip, "port": "10050"}] if ip else []


SNMP_KEYS = ("version", "community", "bulk", "max_repetitions", "contextname", "securityname", "securitylevel",
             "authprotocol", "authpassphrase", "privprotocol", "privpassphrase")
SNMP_V3 = {"contextname", "securityname", "securitylevel", "authprotocol", "authpassphrase", "privprotocol",
           "privpassphrase"}
SNMP_NAMES = {   # names besides the API's codes (GitHub issue #308)
    "securitylevel": {"noauthnopriv": "0", "authnopriv": "1", "authpriv": "2"},
    "authprotocol": {"md5": "0", "sha1": "1", "sha": "1", "sha224": "2", "sha256": "3", "sha384": "4", "sha512": "5"},
    "privprotocol": {"des": "0", "aes128": "1", "aes": "1", "aes192": "2", "aes256": "3", "aes192c": "4",
                     "aes256c": "5"},
}


def snmp_details(snmp, where: str, create: bool) -> dict:
    """`snmp:` of an interface as API details. A new interface gets the defaults (v2, bulk on, the
    {$SNMP_COMMUNITY} macro; v3 authPriv with SHA1/AES128); for an existing one only the keys given, so the
    rest keeps what the server has: the API merges details on update (GitHub issue #308)."""
    snmp = snmp if snmp is not None else {}
    if not isinstance(snmp, dict):
        raise PlanError(f"{where}: snmp is a mapping ({', '.join(SNMP_KEYS)})")
    bad = sorted(set(snmp) - set(SNMP_KEYS))
    if bad:
        raise PlanError(f"{where}: unknown snmp key(s) {', '.join(bad)} (allowed: {', '.join(SNMP_KEYS)})")
    det = {}
    for k, v in snmp.items():
        if k in ("community", "authpassphrase", "privpassphrase") and is_secret(v):
            det[k] = {"$secret": v["secret"]}
        elif k in ("authpassphrase", "privpassphrase"):
            raise PlanError(f"{where}: snmp.{k} is a secret reference ({{secret: <name>}}), never a value")
        elif k == "bulk":
            if str(v).lower() not in ("true", "false", "1", "0", "yes", "no", "on", "off"):
                raise PlanError(f"{where}: snmp.bulk is true or false")
            det[k] = "1" if str(v).lower() in ("true", "1", "yes", "on") else "0"
        elif k in SNMP_NAMES:
            code = SNMP_NAMES[k].get(str(v).lower(), str(v))
            if code not in SNMP_NAMES[k].values():
                raise PlanError(f"{where}: snmp.{k} {v!r} is not one of {', '.join(SNMP_NAMES[k])} "
                                f"(or {', '.join(sorted(set(SNMP_NAMES[k].values())))})")
            det[k] = code
        elif k == "version":
            if str(v) not in ("1", "2", "3"):
                raise PlanError(f"{where}: snmp.version is 1, 2 or 3")
            det[k] = str(v)
        elif k == "max_repetitions":
            if not str(v).isdigit() or not 1 <= int(v) <= 100:
                raise PlanError(f"{where}: snmp.max_repetitions is a number from 1 to 100")
            det[k] = str(int(v))
        else:
            det[k] = str(v)
    version = det.get("version", "2" if create else None)
    if version in ("1", "2") and SNMP_V3 & set(det):
        raise PlanError(f"{where}: {', '.join(sorted(SNMP_V3 & set(det)))} only apply to SNMPv3")
    if version == "3" and "community" in det:
        raise PlanError(f"{where}: community only applies to SNMPv1/v2c")
    if not create:
        return det
    base = {"version": version, "bulk": "1"}
    if version in ("1", "2"):
        base["community"] = "{$SNMP_COMMUNITY}"
    else:
        base.update({"securityname": "", "securitylevel": "2", "authprotocol": "1", "privprotocol": "1"})
    return {**base, **det}


def iface_params(i: dict, where: str = "interfaces", create: bool = True) -> dict:
    t = str(i.get("type", "agent"))
    code = zbxlib.INTERFACE_CODES.get(t, t)
    ip, dns = str(i.get("ip") or ""), str(i.get("dns") or "")
    out = {"type": code, "main": "1", "useip": "1" if ip else "0", "ip": ip, "dns": dns,
           "port": str(i.get("port") or {"1": "10050", "2": "161", "3": "623", "4": "12345"}.get(code, ""))}
    if code == "2":
        out["details"] = snmp_details(i.get("snmp"), where, create)
    elif "snmp" in i:
        raise PlanError(f"{where}: snmp: only applies to an snmp interface")
    return out


def plan_new_host(plan: Plan, z: dict, name: str, inv: dict, want: dict, domain: str, cfg: dict):
    tech = zbxlib.new_host_name(z, name, inv, domain)
    if not tech:
        plan.errors.append(f"hosts.{name}: no Zabbix host and no host_match pattern rule (or zabbix_host_name) to "
                           "name a new one")
        return
    if not want.get("groups"):
        plan.errors.append(f"hosts.{name}: a new host needs groups:")
        return
    ifaces = want["interfaces"] if "interfaces" in want else default_interfaces(inv)
    tags = tags_list({**(want.get("tags") or {}), zbxlib.MANAGED_TAG: zbxlib.MANAGED_VALUE})
    params = {"host": tech, "groups": [{"$hostgroup": g} for g in want["groups"]],
              "templates": [{"$template": t} for t in want.get("templates") or []], "tags": tags,
              "interfaces": [iface_params(i, f"hosts.{name}.interfaces[{n}]") for n, i in enumerate(ifaces)],
              "status": STATUS.get(want.get("status", "enabled"), "0")}
    if want.get("name"):
        params["name"] = str(want["name"])
    if want.get("description"):
        params["description"] = str(want["description"])
    if want.get("inventory"):
        params["inventory_mode"] = "0"
        params["inventory"] = {k: str(v) for k, v in want["inventory"].items()}
    if want.get("proxy"):
        params.update({"monitored_by": "1", "proxyid": {"$proxy": want["proxy"]}})
    enc_text = []
    if "encryption" in want:
        where = f"hosts.{name}.encryption"
        try:
            enc = encryption_want(cfg, where, want["encryption"])
            conn, acc = enc["connect"] or "1", enc["accept"] or "1"      # the API's defaults: unencrypted
            params.update({"tls_connect": conn, "tls_accept": acc})
            enc_text.append(f"encryption connect {tls_label(conn)}, accept {tls_label(acc, True)}")
            if uses_psk(conn, acc):
                p, text = psk_params(cfg, where, enc)
                params.update(p)
                enc_text.append(f"writes {text}")
        except PlanError as e:
            plan.errors.append(str(e))
            return
    plan.add("host", "create", name, "host.create", params,
             [f"+ host {tech} in {', '.join(want['groups'])}"]
             + ([f"templates {', '.join(want.get('templates'))}"] if want.get("templates") else [])
             + [f"interfaces {', '.join(i.get('type', 'agent') for i in ifaces) or 'none (active agent only)'}"]
             + enc_text)
    for macro, val in sorted((want.get("macros") or {}).items()):
        macro_ops(plan, "host", name, {"$host": tech}, [], {macro: val})


def plan_host_update(plan: Plan, scope: zbxlib.Scope, name: str, zh: dict, want: dict, status: str, st: dict,
                     cfg: dict, rotate_psk: bool = False):
    hostid = zh["hostid"]
    plan.allow("host", hostid)
    if status == "absent":
        sole = [m for m in st.get("maintenances") or []
                if [str(h.get("hostid")) for h in m.get("hosts") or []] == [str(hostid)] and not m.get("hostgroups")]
        foreign = [m for m in sole if not str(m.get("name") or "").startswith(zbxlib.MAINTENANCE_PREFIX)]
        if foreign:
            plan.notes.append(f"hosts.{name}: not deleted: it is the only member of maintenance "
                              f"{', '.join(repr(hmlib.clean(m.get('name'), 80)) for m in foreign)}, and Zabbix keeps "
                              "no maintenance without members. Add a host or group to it, or delete it in Zabbix, "
                              "then plan again (the plan changes no window homelab-manager didn't open).")
            return
        for m in sole:          # the window the skill opened for this host's decommission closes with it
            plan.allow("maintenance", m["maintenanceid"])
            plan.add("maintenance", "delete", name, "maintenance.delete", [m["maintenanceid"]],
                     [f"- maintenance {hmlib.clean(m.get('name'), 80)} (opened by homelab-manager, only this host: "
                      "Zabbix refuses the host delete while it stays)"], destructive=True)
        plan.add("host", "delete", name, "host.delete", [hostid], [f"- host {zh['host']} (its history goes too)"],
                 destructive=True)
        return
    params, changes, destructive = {"hostid": hostid}, [], False
    cur_groups = zbxlib.host_group_names(zh)
    if "groups" in want:
        keep = [g for g in cur_groups if not scope.host_group(g)]
        new = list(dict.fromkeys(keep + list(want["groups"])))
        if set(new) != set(cur_groups):
            params["groups"] = [{"$hostgroup": g} for g in new]
            changes.append("groups " + " ".join([f"+{g}" for g in new if g not in cur_groups]
                                                 + [f"-{g}" for g in cur_groups if g not in new]))
    cur_t = [t["host"] for t in zh.get("parentTemplates") or []]
    if "templates" in want and set(cur_t) != set(want["templates"]):
        params["templates"] = [{"$template": t} for t in want["templates"]]
        gone = sorted(set(cur_t) - set(want["templates"]))
        if gone and want.get("unlink") != "keep":
            params["templates_clear"] = [{"$template": t} for t in gone]
            destructive = True
        changes.append("templates " + " ".join([f"+{t}" for t in want["templates"] if t not in cur_t]
                                                + [f"-{t}" for t in gone])
                       + (" (unlinked and cleared: their items and history on this host go)" if
                          gone and want.get("unlink") != "keep" else ""))
    tags = dict(want.get("tags") or {})
    if status == "decommissioned":
        old = {t["tag"]: t["value"] for t in zh.get("tags") or []}
        tags[DECOM_TAG] = old.get(DECOM_TAG) or today()
    if "tags" in want or status == "decommissioned":
        wt = tags_list({**tags, zbxlib.MANAGED_TAG: zbxlib.MANAGED_VALUE})
        if norm_tags(zh.get("tags")) != norm_tags(wt):
            params["tags"] = wt
            changes.append("tags " + ", ".join(f"{t['tag']}={t['value']}" for t in wt))
    want_status = STATUS.get(status, "0")
    if str(zh.get("status")) != want_status:
        params["status"] = want_status
        changes.append("disable" + (" (decommissioned)" if status == "decommissioned" else "")
                       if want_status == "1" else "enable")
    for key in ("name", "description"):
        if key in want and str(zh.get(key) or "") != str(want[key]):
            params[key] = str(want[key])
            changes.append(key)
    if want.get("inventory"):
        cur_inv = zh.get("inventory") if isinstance(zh.get("inventory"), dict) else {}
        diff = {k: str(v) for k, v in want["inventory"].items() if str(cur_inv.get(k) or "") != str(v)}
        if str(zh.get("inventory_mode")) == "-1" or diff:
            if str(zh.get("inventory_mode")) == "-1":
                params["inventory_mode"] = "0"
            if diff:
                params["inventory"] = diff
            changes.append("inventory " + ", ".join(sorted(diff)) if diff else "inventory on")
    if "proxy" in want:
        proxies = st.get("proxies") or {}
        want_px = proxies.get(want["proxy"]) if want["proxy"] else "0"
        if str(zh.get("proxyid") or "0") != str(want_px):
            if want["proxy"]:
                params.update({"monitored_by": "1", "proxyid": {"$proxy": want["proxy"]}})
            else:
                params.update({"monitored_by": "0", "proxyid": "0"})
            changes.append(f"proxy → {want['proxy'] or 'server'}")
    if "encryption" in want:
        try:
            plan_encryption(cfg, f"hosts.{name}.encryption", want["encryption"], zh, params, changes, rotate_psk)
        except PlanError as e:
            plan.errors.append(str(e))
            return
    if len(params) > 1:
        plan.add("host", "update", name, "host.update", params, changes, destructive=destructive)
    if "macros" in want:
        macro_ops(plan, "host", name, {"$hostid": hostid}, zh.get("macros"), want["macros"])
    if "interfaces" in want:
        plan_interfaces(plan, name, zh, want["interfaces"])


def plan_encryption(cfg: dict, where: str, entry, zh: dict, params: dict, changes: list[str], rotate_psk: bool):
    """tls_connect / tls_accept against the host (one left out keeps the host's). Identity and PSK are write-only,
    so never compared: they go with a change of connect or accept, or with --rotate-psk, whenever the result uses
    PSK."""
    enc = encryption_want(cfg, where, entry)
    cur_c, cur_a = str(zh.get("tls_connect") or "1"), str(zh.get("tls_accept") or "1")
    new_c, new_a = enc["connect"] or cur_c, enc["accept"] or cur_a
    moved = (new_c, new_a) != (cur_c, cur_a)
    if moved:
        params.update({"tls_connect": new_c, "tls_accept": new_a})
        parts = []
        if cur_c != new_c:
            parts.append(f"connect {tls_label(cur_c)} → {tls_label(new_c)}")
        if cur_a != new_a:
            parts.append(f"accept {tls_label(cur_a, True)} → {tls_label(new_a, True)}")
        changes.append("encryption " + ", ".join(parts))
    if uses_psk(new_c, new_a) and (moved or rotate_psk):
        p, text = psk_params(cfg, where, enc)
        params.update(p)
        changes.append(f"writes {text}" + ("" if moved else " (--rotate-psk)"))


def plan_interfaces(plan: Plan, name: str, zh: dict, desired: list[dict]):
    """The host's interfaces as one host.update carrying the complete list (existing ones by interfaceid, so items
    stay bound; one left out is removed): Zabbix 8.0 has no hostinterface.create/update/delete in its API (GitHub
    issue #309), and host.update with interfaces works on every version the skill supports."""
    have: dict[str, list[dict]] = {}
    for i in zh.get("interfaces") or []:
        have.setdefault(str(i.get("type")), []).append(i)
    for lst in have.values():
        lst.sort(key=lambda i: (str(i.get("main")) != "1", int(i.get("interfaceid") or 0)))
    seen: dict[str, int] = {}
    wanted, changes, kept = [], [], []
    for n, d in enumerate(desired):
        where = f"hosts.{name}.interfaces[{n}]"
        try:
            p = iface_params(d, where, create=True)
            t = p["type"]
            cur = have.get(t, [])[seen.get(t, 0)] if seen.get(t, 0) < len(have.get(t, [])) else None
            if cur is not None:
                p = iface_params(d, where, create=False)
        except PlanError as e:
            plan.errors.append(str(e))
            return
        idx = seen.get(t, 0)
        seen[t] = idx + 1
        p["main"] = "1" if idx == 0 else "0"
        label = f"{zbxlib.INTERFACE_TYPES.get(t, t)} interface {p['ip'] or p['dns']}:{p['port']}"
        if cur is None:
            wanted.append(p)
            changes.append(f"+ {label}")
            continue
        diff = [k for k in ("useip", "ip", "dns", "port") if str(cur.get(k) or "") != p[k]]
        if str(cur.get("main")) != p["main"]:
            diff.append("main")
        cd = cur.get("details") or {}
        diff += [f"details.{k}" for k, v in (p.get("details") or {}).items()
                 if not isinstance(v, dict) and str(cd.get(k) or "") != v]
        entry = {"interfaceid": cur["interfaceid"], **{k: p[k] for k in ("type", "main", "useip", "ip", "dns", "port")}}
        if diff and p.get("details"):
            entry["details"] = p["details"]
        wanted.append(entry)
        kept.append(cur["interfaceid"])
        if diff:
            changes.append(f"~ {label} ({', '.join(diff)})")
    removed = [cur for t, lst in have.items() for cur in lst[seen.get(t, 0):]]
    for cur in removed:
        changes.append(f"- {zbxlib.INTERFACE_TYPES.get(str(cur.get('type')), cur.get('type'))} interface "
                       f"{cur.get('ip') or cur.get('dns')}:{cur.get('port')} (fails if items use it)")
    if not changes:
        return
    for ident in kept:
        plan.allow("interface", ident)
    plan.add("interface", "update", name, "host.update", {"hostid": zh["hostid"], "interfaces": wanted}, changes,
             destructive=bool(removed))


# --------------------------------------------------------------------------- web, certificates, services (#171)

CERT_KEY = 'web.certificate.get["{host}","{port}"]'


def plan_web(plan: Plan, conf: dict, st: dict, m: zbxlib.Match, scope: zbxlib.Scope):
    """`web:` entries: a web scenario on a managed host, and with tls_expiry_days an agent 2 certificate item, a
    dependent expiry item and a trigger. Matched by (host, name); scenarios tagged managed-by and no longer listed
    are removed."""
    entries = conf.get("web") or []
    want_keys = set()
    tag = [{"tag": zbxlib.MANAGED_TAG, "value": zbxlib.MANAGED_VALUE}]
    for e in entries:
        name, host = e.get("name"), e.get("host")
        zh = m.pairs.get(host)
        if not name or not e.get("url"):
            plan.errors.append(f"web: an entry needs name and url ({e})")
            continue
        if zh is None or not scope.host_managed(zh, True):
            plan.errors.append(f"web.{name}: host {host!r} isn't a managed Zabbix host (list it under hosts: first)")
            continue
        plan.allow("host", zh["hostid"])
        want_keys.add((zh["hostid"], name))
        step = {"name": name, "url": str(e["url"]), "status_codes": str(e.get("status_codes", "200")),
                "timeout": str(e.get("timeout", "15s")), "required": str(e.get("required", "")), "no": "1",
                "follow_redirects": "1"}
        params = {"name": name, "hostid": zh["hostid"], "delay": str(e.get("delay", "1m")), "steps": [step], "tags": tag}
        cur = next((t for t in st.get("httptests") or [] if t["hostid"] == zh["hostid"] and t["name"] == name), None)
        if cur is None:
            plan.add("web", "create", f"{host}/{name}", "httptest.create", params, [f"+ web scenario {e['url']}"])
        else:
            s0 = (cur.get("steps") or [{}])[0]
            diff = [k for k in ("url", "status_codes", "timeout", "required") if str(s0.get(k) or "") != step[k]]
            if str(cur.get("delay")) != params["delay"]:
                diff.append("delay")
            if diff:
                plan.allow("httptest", cur["httptestid"])
                plan.add("web", "update", f"{host}/{name}", "httptest.update",
                         {"httptestid": cur["httptestid"], "delay": params["delay"], "steps": [step]},
                         [f"~ web scenario ({', '.join(diff)})"])
        days = e.get("tls_expiry_days")
        if days and str(e["url"]).startswith("https://"):
            plan_cert(plan, e, zh, int(days), st)
    for t in st.get("httptests") or []:
        if (t["hostid"], t["name"]) not in want_keys and t["hostid"] in {z["hostid"] for z in m.pairs.values()}:
            plan.allow("httptest", t["httptestid"])
            plan.add("web", "delete", t["name"], "httptest.delete", [t["httptestid"]],
                     ["- web scenario (no longer in zabbix/config.yaml)"], destructive=True)


def plan_cert(plan: Plan, e: dict, zh: dict, days: int, st: dict):
    from urllib.parse import urlsplit
    u = urlsplit(str(e["url"]))
    key = CERT_KEY.format(host=u.hostname, port=u.port or 443)
    passive = [i for i in zh.get("interfaces") or [] if str(i.get("type")) == "1"]
    have = [i for i in st.get("cert_items") or [] if i["hostid"] == zh["hostid"] and i["key_"] == key]
    if have:
        return
    tag = [{"tag": zbxlib.MANAGED_TAG, "value": zbxlib.MANAGED_VALUE}]
    master = {"hostid": zh["hostid"], "name": f"Certificate {u.hostname}", "key_": key, "type": "0" if passive else "7",
              "value_type": "4", "delay": "1h", "history": "1d", "trends": "0", "tags": tag}
    if passive:
        master["interfaceid"] = passive[0]["interfaceid"]
    target = f"{e.get('host')}/{e['name']}"
    plan.add("cert", "create", target, "item.create", master, [f"+ certificate check {u.hostname}:{u.port or 443}"])
    dep = {"hostid": zh["hostid"], "name": f"Certificate {u.hostname}: expires", "key_": f"cert.expiry[{u.hostname}]",
           "type": "18", "master_itemid": {"$item": key, "hostid": zh["hostid"]}, "value_type": "3", "units": "unixtime",
           "preprocessing": [{"type": "12", "params": "$.x509.not_after.timestamp", "error_handler": "0",
                              "error_handler_params": ""}], "tags": tag}
    plan.add("cert", "create", target, "item.create", dep, ["+ expiry item"])
    expr = f"last(/{zh['host']}/cert.expiry[{u.hostname}])-now()<{days}d"
    plan.add("cert", "create", target, "trigger.create",
             {"description": f"Certificate of {u.hostname} expires in less than {days} days", "expression": expr,
              "priority": "3", "tags": tag}, [f"+ trigger < {days} days"])


def plan_services(plan: Plan, conf: dict, st: dict):
    """`services:` (a tree by children names, problem tags drive the status) and `slas:` (by service tags)."""
    by_name = {s["name"]: s for s in st.get("services") or []}
    listed = conf.get("services") or []
    names = {s.get("name") for s in listed}
    order, seen = [], set()
    entries = {s.get("name"): s for s in listed}

    def visit(n, path=()):
        if n in seen or n not in entries:
            return
        if n in path:
            plan.errors.append(f"services: {n} is its own descendant")
            return
        for ch in entries[n].get("children") or []:
            visit(ch, path + (n,))
        seen.add(n)
        order.append(entries[n])
    for n in list(entries):
        visit(n)
    listed = order + [s for s in listed if not s.get("name")]
    for s in listed:
        name = s.get("name")
        if not name:
            plan.errors.append("services: an entry needs a name")
            continue
        unknown = [ch for ch in s.get("children") or [] if ch not in names and ch not in by_name]
        if unknown:
            plan.errors.append(f"services.{name}: unknown child service(s): {', '.join(unknown)}")
            continue
        params = {"name": name, "algorithm": str(s.get("algorithm", 2)), "sortorder": str(s.get("sortorder", 0)),
                  "description": str(s.get("description", "")),
                  "problem_tags": [{"tag": str(t["tag"]), "operator": "0", "value": str(t.get("value", ""))}
                                   for t in s.get("problem_tags") or []],
                  "tags": tags_list({**(s.get("tags") or {}), zbxlib.MANAGED_TAG: zbxlib.MANAGED_VALUE}),
                  "children": [{"$service": ch} for ch in s.get("children") or []]}
        cur = by_name.get(name)
        if cur is None:
            plan.add("service", "create", name, "service.create", params, ["+ service"])
            continue
        if (zbxlib.MANAGED_TAG, zbxlib.MANAGED_VALUE) not in norm_tags(cur.get("tags")):
            plan.errors.append(f"services.{name}: a service of that name exists and isn't managed by homelab-manager")
            continue
        diff = []
        for k in ("algorithm", "sortorder", "description"):
            if str(cur.get(k) or "") != params[k]:
                diff.append(k)
        if sorted((t["tag"], t["value"]) for t in cur.get("problem_tags") or []) != \
                sorted((t["tag"], t["value"]) for t in params["problem_tags"]):
            diff.append("problem tags")
        if sorted(c["name"] for c in cur.get("children") or []) != sorted(s.get("children") or []):
            diff.append("children")
        if norm_tags(cur.get("tags")) != norm_tags(params["tags"]):
            diff.append("tags")
        if diff:
            plan.allow("service", cur["serviceid"])
            plan.add("service", "update", name, "service.update", {"serviceid": cur["serviceid"], **params},
                     [f"~ {', '.join(diff)}"])
    slas = {s["name"]: s for s in st.get("slas") or []}
    for s in conf.get("slas") or []:
        name = s.get("name")
        params = {"name": name, "slo": str(s.get("slo", "99.9")),
                  "period": str({"daily": 0, "weekly": 1, "monthly": 2, "quarterly": 3, "annually": 4}
                                .get(str(s.get("period", "monthly")), s.get("period", 2))),
                  "timezone": str(s.get("timezone") or "UTC"),
                  "description": "managed-by homelab-manager",
                  "service_tags": [{"tag": str(t["tag"]), "operator": "0", "value": str(t.get("value", ""))}
                                   for t in s.get("service_tags") or []]}
        cur = slas.get(name)
        if cur is None:
            plan.add("sla", "create", name, "sla.create", params, [f"+ SLA {params['slo']} %"])
        elif "homelab-manager" not in str(cur.get("description") or ""):
            plan.errors.append(f"slas.{name}: an SLA of that name exists and isn't managed by homelab-manager")
        else:
            diff = [k for k in ("slo", "period", "timezone") if str(cur.get(k)) != params[k] and
                    not (k == "slo" and float(cur.get(k) or 0) == float(params[k]))]
            if sorted((t["tag"], t["value"]) for t in cur.get("service_tags") or []) != \
                    sorted((t["tag"], t["value"]) for t in params["service_tags"]):
                diff.append("service tags")
            if diff:
                plan.allow("sla", cur["slaid"])
                plan.add("sla", "update", name, "sla.update", {"slaid": cur["slaid"], **params}, [f"~ {', '.join(diff)}"])


# --------------------------------------------------------------------------- global objects (#174, admin token)

def mfa_api(version) -> bool:
    """Zabbix 7.0 brought MFA (mfa.get, a user group's mfa_status and mfaid)."""
    try:
        return tuple(int(x) for x in str(version).split(".")[:2]) >= (7, 0)
    except ValueError:
        return False


GUI_ACCESS = {"default": "0", "internal": "1", "ldap": "2", "disabled": "3"}
USERGROUP_KEYS = ("gui_access", "mfa_status", "mfa")   # never users, rights, users_status (GitHub issue #224)


def plan_usergroups(plan: Plan, entries, st: dict):
    """objects.usergroup (GitHub issue #224): existing user groups by name, only their frontend access (gui_access:
    default | internal | ldap | disabled) and MFA (mfa_status: true/false, mfa: the method's name or default).
    Membership, rights and disabling a group's users stay in the Zabbix UI. Turning a group's frontend off while a
    Super admin is in it needs `confirm: true` on the entry (it may be the account the UI is used with)."""
    groups = st.get("usergroup") or {}
    methods = st.get("mfa_methods")
    supers = {g["name"] for u in st.get("users") or [] if str((u.get("role") or {}).get("type")) == "3"
              for g in u.get("usrgrps") or []}
    for e in entries or []:
        name = e.get("name")
        want = dict(e.get("params") or {})
        where = f"objects.usergroup.{name}"
        if not name:
            plan.errors.append("objects.usergroup: an entry needs a name")
            continue
        if e.get("absent"):
            plan.errors.append(f"{where}: user groups are never deleted here (the Zabbix UI)")
            continue
        bad = sorted(set(want) - set(USERGROUP_KEYS))
        if bad:
            plan.errors.append(f"{where}: {', '.join(bad)} not managed here (only {', '.join(USERGROUP_KEYS)}): "
                               "members, rights and users_status stay in the Zabbix UI")
            continue
        cur = groups.get(name)
        if cur is None:
            plan.errors.append(f"{where}: no such user group (groups are created in the Zabbix UI)")
            continue
        params, changes = {}, []
        if "gui_access" in want:
            g = GUI_ACCESS.get(str(want["gui_access"]).lower(), str(want["gui_access"]))
            if g not in GUI_ACCESS.values():
                plan.errors.append(f"{where}: gui_access is one of {', '.join(GUI_ACCESS)}")
                continue
            if g == "3" and name in supers and not e.get("confirm"):
                plan.errors.append(f"{where}: gui_access disabled locks a Super admin of this group out of the "
                                   "frontend: with the user's yes add `confirm: true` to the entry")
                continue
            if str(cur.get("gui_access")) != g:
                params["gui_access"] = g
                changes.append(f"gui_access {cur.get('gui_access')} → {g}")
        if ("mfa_status" in want or "mfa" in want) and methods is None:
            plan.errors.append(f"{where}: MFA needs Zabbix 7.0 or newer")
            continue
        if "mfa_status" in want:
            m = "1" if str(want["mfa_status"]).lower() in ("1", "true", "yes", "enabled", "on") else "0"
            if m == "1" and not methods:
                plan.errors.append(f"{where}: no MFA method on the server yet: add one (Users → Authentication → "
                                   "MFA settings), then plan again")
                continue
            if str(cur.get("mfa_status")) != m:
                params["mfa_status"] = m
                changes.append(f"mfa_status {cur.get('mfa_status')} → {m}")
        if "mfa" in want:
            mid = "0" if str(want["mfa"]).lower() == "default" else (methods or {}).get(str(want["mfa"]))
            if mid is None:
                plan.errors.append(f"{where}: no MFA method {want['mfa']!r} (there are: "
                                   f"{', '.join(sorted(methods or {})) or 'none'})")
                continue
            if str(cur.get("mfaid") or "0") != str(mid):
                params["mfaid"] = str(mid)
                changes.append(f"mfa → {want['mfa']}")
        if params:
            plan.allow("usergroup", cur["usrgrpid"])
            plan.add("usergroup", "update", name, "usergroup.update", {"usrgrpid": cur["usrgrpid"], **params},
                     ["~ usergroup: " + "; ".join(changes)], admin=True)


def _norm(v):
    if isinstance(v, dict):
        return {k: _norm(x) for k, x in sorted(v.items())}
    if isinstance(v, list):
        return [_norm(x) for x in v]
    return "" if v is None else str(v)


_OPS = ("operations", "recovery_operations", "update_operations")
# Lists Zabbix returns in its own order (GitHub issue #246): compared as multisets, by path ("*" = any list
# index). Only these: in other lists order matters (a media type's script parameters, webhook parameters).
UNORDERED = {"action": frozenset([("filter", "conditions"), *((o,) for o in _OPS),
                                  *((o, "*", sub) for o in _OPS for sub in ("opmessage_grp", "opmessage_usr",
                                                                           "opcommand_hst", "opcommand_grp",
                                                                           "opgroup", "optemplate", "opconditions",
                                                                           "optag", "opinventory"))])}


def _subset(want, have, unordered=frozenset(), path: tuple = ()) -> bool:
    """Every key the config sets has the same value on the server, after normalising. Lists compare whole, in
    order, except at the paths in `unordered`: there each wanted element must match a distinct server element and
    the lengths must agree (with a custom expression an action condition's formulaid is part of the element; with
    and/or Zabbix assigns it, and it is ignored unless the config sets it). A secret (zbx_objects.ANY) matches
    whatever the server has: its value never comes back."""
    if want is zbx_objects.ANY:
        return True
    if isinstance(want, dict):
        return isinstance(have, dict) and all(_subset(v, have.get(k), unordered, path + (k,))
                                              for k, v in want.items())
    if isinstance(want, list):
        if not isinstance(have, list) or len(want) != len(have):
            return False
        sub = path + ("*",)
        if path not in unordered:
            return all(_subset(w, h, unordered, sub) for w, h in zip(want, have))
        return _multiset(want, have, unordered, sub)
    return _norm(want) == _norm(have)


def _multiset(want: list, have: list, unordered, path: tuple) -> bool:
    """A distinct server element for every wanted one (bipartite matching: a greedy pick could take an element a
    later, more specific one needs)."""
    cand = [[j for j, h in enumerate(have) if _subset(w, h, unordered, path)] for w in want]
    owner: dict[int, int] = {}

    def place(i: int, seen: set) -> bool:
        for j in cand[i]:
            if j not in seen:
                seen.add(j)
                if j not in owner or place(owner[j], seen):
                    owner[j] = i
                    return True
        return False
    return all(place(i, set()) for i in range(len(want)))


def drule_ranges_ok(params: dict, cfg: dict) -> str | None:
    ranges = [ipaddress.ip_network(r, strict=False) for r in hmlib.get(cfg, "network.authorized_ranges") or []]
    for part in str(params.get("iprange") or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                lo, hi = part.split("-", 1)
                base = lo.rsplit(".", 1)[0]
                nets = [ipaddress.ip_network(lo, strict=False),
                        ipaddress.ip_network(hi if "." in hi else f"{base}.{hi}", strict=False)]
            else:
                nets = [ipaddress.ip_network(part, strict=False)]
        except ValueError:
            return f"iprange {part!r} is not an address range"
        for n in nets:
            if not any(n.subnet_of(r) for r in ranges if r.version == n.version):
                return f"iprange {part} is outside network.authorized_ranges"
    return None


def plan_autoregistration(plan: Plan, entry, st: dict, cfg: dict, rotate_psk: bool = False):
    """`autoregistration: {accept: [unencrypted, psk], psk_identity, psk_secret}` (GitHub issue #230): what
    Administration → General → Autoregistration accepts from agents that register themselves (Super admin only).
    Identity and PSK are write-only: written when accept changes, or with --rotate-psk."""
    cur = st.get("autoregistration")
    if cur is None:
        return
    if cur.get("_error"):
        plan.errors.append(f"autoregistration: the admin token can't read it ({cur['_error']}): it needs a Super "
                           "admin (docs/zabbix-api-users.md)")
        return
    try:
        enc = encryption_want(cfg, "autoregistration", entry, host=False)
        cur_a = str(cur.get("tls_accept") or "1")
        new_a = enc["accept"] or cur_a
        params, changes = {}, []
        if cur_a != new_a:
            params["tls_accept"] = new_a
            changes.append(f"accept {tls_label(cur_a, True)} → {tls_label(new_a, True)}")
        if uses_psk("1", new_a) and (params or rotate_psk):
            p, text = psk_params(cfg, "autoregistration", enc)
            params.update(p)
            changes.append(f"writes {text}" + ("" if "tls_accept" in params else " (--rotate-psk)"))
    except PlanError as e:
        plan.errors.append(str(e))
        return
    if params:
        plan.add("autoregistration", "update", "autoregistration", "autoregistration.update", params,
                 ["~ " + "; ".join(changes)], admin=True)


def plan_admin(plan: Plan, conf: dict, st: dict, cfg: dict, rotate_psk: bool = False):
    if "autoregistration" in conf:
        plan_autoregistration(plan, conf.get("autoregistration") or {}, st, cfg, rotate_psk)
    have = st.get("global_macros") or {}
    for macro, want in sorted((conf.get("global_macros") or {}).items()):
        secret = is_secret(want)
        wval = {"$secret": want["secret"]} if secret else str(want.get("value") if isinstance(want, dict) else want)
        wtype = "1" if secret else "0"
        cur = have.get(macro)
        if cur is None:
            plan.add("global_macro", "create", macro, "usermacro.createglobal",
                     {"macro": macro, "value": wval, "type": wtype}, ["+ global macro"], admin=True)
        elif str(cur.get("type")) != wtype or (not secret and str(cur.get("value")) != wval) or \
                (secret and isinstance(want, dict) and want.get("rotate")):
            plan.allow("globalmacro", cur["globalmacroid"])
            plan.add("global_macro", "update", macro, "usermacro.updateglobal",
                     {"globalmacroid": cur["globalmacroid"], "value": wval, "type": wtype}, ["~ global macro"],
                     admin=True)
    objects = conf.get("objects") if isinstance(conf.get("objects"), dict) else {}
    if "usergroup" in objects and not zbx_objects.manage_access(cfg):
        plan_usergroups(plan, objects["usergroup"], st)       # settings only (GitHub issue #224)
    # without zabbix.manage_access users, membership and roles stay read-only (GitHub #174 triage): differences
    # are reported, never changed; a user group's frontend access and MFA are objects.usergroup (#224)
    users = {u["username"]: u for u in st.get("users") or []}
    for user, want in ((conf.get("access") or {}).get("users") or {}).items():
        want = want or {}
        cur = users.get(user)
        if cur is None:
            plan.notes.append(f"access.users.{user}: not on the server (read-only here: create it in the Zabbix UI)")
            continue
        diff = []
        if want.get("role") and (cur.get("role") or {}).get("name") != want["role"]:
            diff.append(f"role {(cur.get('role') or {}).get('name')} (want {want['role']})")
        if "groups" in want and sorted(g["name"] for g in cur.get("usrgrps") or []) != sorted(want["groups"]):
            diff.append("groups " + ", ".join(sorted(g["name"] for g in cur.get("usrgrps") or [])))
        if diff:
            plan.notes.append(f"access.users.{user}: differs — {'; '.join(diff)} (read-only: change it in the UI)")


# --------------------------------------------------------------------------- output, plan file, apply

def plan_text(plan: Plan) -> str:
    lines = []
    for o in plan.ops:
        sign = {"create": "+", "update": "~", "delete": "-"}[o["action"]]
        lines.append(f"  {sign} {o['kind']} {o['target']}: " + "; ".join(o["changes"])
                     + ("  [DESTRUCTIVE]" if o["destructive"] else "") + ("  [admin]" if o["admin"] else ""))
    c = plan.counts()
    lines.append(f"Plan: +{c['create']} create, ~{c['update']} update, -{c['delete']} delete"
                 + (f", {sum(o['destructive'] for o in plan.ops)} destructive" if any(o["destructive"] for o in plan.ops)
                    else ""))
    for n in plan.notes:
        lines.append(f"  note: {n}")
    for e in plan.errors:
        lines.append(f"  ERROR: {e}")
    return "\n".join(lines)


def fingerprint(ops: list[dict]) -> str:
    return hashlib.sha256(json.dumps(ops, sort_keys=True).encode()).hexdigest()


def compute(cfg: dict, c: zbxlib.Client, admin_c, inv: dict, admin: bool,
            rotate_psk: bool = False) -> tuple[Plan, dict]:
    root = Path(cfg["_root"])
    conf = load_conf(root)
    st = read_state(c, admin_c if admin else None)
    return build_plan(cfg, conf, st, inv, admin=admin, rotate_psk=rotate_psk), st


def cmd_plan(a, cfg) -> int:
    import zabbix_api
    root = Path(cfg["_root"])
    c = zbxlib.connect(cfg, "ro")
    admin_c = None
    if a.admin:
        admin_c = zbxlib.connect(cfg, "admin")
        admin_c.role = "ro"          # planning only reads, whatever the token could do
    rotate = bool(getattr(a, "rotate_psk", False))
    plan, st = compute(cfg, c, admin_c, zabbix_api.inventory(root, cfg), a.admin, rotate)
    plan.notes += zbx_lld.macro_notes(c, plan, st)
    print(plan_text(plan))
    if plan.errors:
        print(f"{len(plan.errors)} error(s): fix zabbix/config.yaml (nothing saved)", file=sys.stderr)
        return 1
    if not plan.ops:
        print("No changes: the server matches zabbix/config.yaml.")
        return 0
    out = root / (a.out or PLAN)
    out.parent.mkdir(parents=True, exist_ok=True)
    data = {"version": PLAN_VERSION, "created_at": zbxlib_now(), "server": c.version(), "admin": bool(a.admin),
            "rotate_psk": rotate, "ops": plan.ops, "fingerprint": fingerprint(plan.ops)}
    hmlib.atomic_write(out, json.dumps(data, indent=2) + "\n")
    full, base = out.resolve(), root.resolve()
    shown = full.relative_to(base) if full.is_relative_to(base) else full      # --out outside the repo (GitHub #307)
    print(f"Saved {shown}. With the user's yes: with_secrets.py "
          f"{zbxlib.secret_name(cfg, 'rw')}{' ' + zbxlib.secret_name(cfg, 'admin') if a.admin else ''}"
          f"{''.join(' ' + s for s in plan_secrets(plan.ops))} -- python3 …/zabbix_api.py apply {shown}")
    return 0


def zbxlib_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def check_psk(op: dict, res: "Resolver"):
    """A PSK the op writes must be one Zabbix takes (32+ hex digits); checked before the first write, never shown."""
    ref = op["params"].get("tls_psk") if isinstance(op["params"], dict) else None
    if isinstance(ref, dict) and "$secret" in ref and not psk_ok(res.secret(ref["$secret"])):
        raise PlanError(f"secret {ref['$secret']!r} is not a PSK (Zabbix needs at least 32 hex digits)")


def plan_secrets(ops) -> list[str]:
    found = set()

    def walk(v):
        if isinstance(v, dict):
            if "$secret" in v:
                found.add(v["$secret"])
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    for o in ops:
        walk(o["params"])
    return sorted(found)


class Resolver:
    """Turns the plan's name references into ids at apply time ({"$hostgroup": name} → {"groupid": id} …)."""

    def __init__(self, c: zbxlib.Client, st: dict, cfg: dict, env=None):
        self.c, self.st, self.cfg = c, st, cfg
        self.env = os.environ if env is None else env
        self.hosts = {h["host"]: h["hostid"] for h in st["hosts"]}

    def secret(self, name: str) -> str:
        var = secret_env(self.cfg, name)
        v = self.env.get(var)
        if not v:
            raise PlanError(f"secret {name!r} ({var}) is not in the environment: add it to with_secrets.py")
        return v

    def __call__(self, v, key: str | None = None):
        if isinstance(v, dict):
            if "$hostgroup" in v:
                return {"groupid": self.st["hostgroups"][v["$hostgroup"]]}
            if "$templategroup" in v:
                return {"groupid": self.st["templategroups"][v["$templategroup"]]}
            if "$template" in v:
                tid = self.st["templates"][v["$template"]]["templateid"]
                return tid if key == "hostid" else {"templateid": tid}
            if "$host" in v:
                return self.hosts[v["$host"]]
            if "$hostid" in v:
                return v["$hostid"]
            if "$proxy" in v:
                return self.st["proxies"][v["$proxy"]]
            if "$secret" in v:
                return self.secret(v["$secret"])
            if "$service" in v:
                return {"serviceid": self.st["services_by_name"][v["$service"]]}
            if "$item" in v:
                return self.st["items_by_key"][(v["hostid"], v["$item"])]
            if "$ref" in v:
                return self.ref(v)
            return {k: self(x, k) for k, x in v.items()}
        if isinstance(v, list):
            return [self(x, key) for x in v]
        return v

    def ref(self, v: dict) -> str:
        """{"$ref": kind, "name": …, "host": …} → the object's id (a scalar), also of one this apply created."""
        kind, name = v["$ref"], v.get("name")
        if kind == "hostgroup" and name in self.st["hostgroups"]:
            return self.st["hostgroups"][name]
        if kind == "templategroup" and name in self.st["templategroups"]:
            return self.st["templategroups"][name]
        index = self.st.get("_refs")
        ident = index.lookup(kind, name, v.get("host")) if index is not None and kind in zbx_objects.REFS else None
        if ident is None:
            raise PlanError(f"no {kind} {name!r}" + (f" on {v['host']}" if v.get("host") else ""))
        return ident

    def created(self, op: dict, result):
        """Remember ids of objects this apply created, for later ops that reference them."""
        ids = (result or {})
        def first(field):
            return (ids.get(field) or [None])[0]
        p = op["params"]
        if op["method"] == "hostgroup.create":
            self.st["hostgroups"][p["name"]] = first("groupids")
        elif op["method"] == "templategroup.create":
            self.st["templategroups"][p["name"]] = first("groupids")
        elif op["method"] == "template.create":
            self.st["templates"][p["host"]] = {"templateid": first("templateids")}
            if self.st.get("_refs") is not None:
                self.st["_refs"].created("template", p["host"], first("templateids"))
        elif op["method"] == "host.create":
            self.hosts[p["host"]] = first("hostids")
            if self.st.get("_refs") is not None:
                self.st["_refs"].created("host", p["host"], first("hostids"))
        elif op["method"] == "service.create":
            self.st.setdefault("services_by_name", {})[p["name"]] = first("serviceids")
        elif op["method"] == "item.create":
            self.st.setdefault("items_by_key", {})[(p["hostid"], p["key_"])] = first("itemids")


ID_FIELDS = {"hostid": "host", "templateid": "template", "hostmacroid": "hostmacro", "interfaceid": "interface",
             "httptestid": "httptest", "serviceid": "service", "slaid": "sla", "globalmacroid": "globalmacro",
             "actionid": "action", "mediatypeid": "mediatype", "druleid": "drule", "regexpid": "regexp",
             "usrgrpid": "usergroup"}
DELETE_KIND = {"host.delete": "host", "usermacro.delete": "hostmacro", "maintenance.delete": "maintenance",
               "httptest.delete": "httptest", "action.delete": "action", "mediatype.delete": "mediatype",
               "drule.delete": "drule", "regexp.delete": "regexp"}


def check_ids(op: dict, plan: Plan):
    """Defence in depth: an update or delete may only name ids the rebuilt plan resolved; an id field that is there
    but empty is refused too (GitHub issue #362)."""
    if op["action"] == "create":
        hid = op["params"].get("hostid") if isinstance(op["params"], dict) else None
        if isinstance(hid, str) and hid not in plan.allowed.get("host", set()):
            raise PlanError(f"{op['kind']} {op['target']}: host id {hid} is not in the managed scope")
        return
    if op.get("idkind"):                    # objects.<kind> (GitHub issue #247): the id field of that kind
        idf = zbx_objects.SPECS[op["idkind"]]["idf"]
        ids = op["params"] if op["action"] == "delete" else [op["params"].get(idf)] if idf else []
        bad = [i for i in ids if str(i) not in plan.allowed.get(op["idkind"], set())]
    elif op["method"] in DELETE_KIND:
        kind = DELETE_KIND[op["method"]]
        bad = [i for i in op["params"] if str(i) not in plan.allowed.get(kind, set())]
    else:
        bad = [f"{f}={op['params'][f]}" for f, kind in ID_FIELDS.items()
               if f in op["params"] and (not op["params"][f] or isinstance(op["params"][f], str)
                                         and op["params"][f] not in plan.allowed.get(kind, set()))]
        bad += [f"interfaceid={i['interfaceid']}" for i in op["params"].get("interfaces") or []   # GitHub #309
                if isinstance(i, dict) and "interfaceid" in i
                and str(i["interfaceid"]) not in plan.allowed.get("interface", set())]
    if bad:
        raise PlanError(f"{op['kind']} {op['target']}: id(s) {', '.join(map(str, bad))} are not in the managed scope")


def cmd_apply(a, cfg) -> int:
    import zabbix_api
    root = Path(cfg["_root"])
    path = Path(a.plan_file)
    path = path if path.is_absolute() else Path.cwd() / path
    try:
        saved = json.loads(path.read_text())
    except (OSError, ValueError) as e:
        raise hmlib.ConfigError(f"plan file {a.plan_file}: {e}")
    if saved.get("version") != PLAN_VERSION or fingerprint(saved.get("ops") or []) != saved.get("fingerprint"):
        raise hmlib.ConfigError("the plan file was edited or comes from another version: run plan again")
    c = zbxlib.connect(cfg, "rw")
    admin_c = zbxlib.connect(cfg, "admin") if saved.get("admin") else None
    plan, st = compute(cfg, c, admin_c, zabbix_api.inventory(root, cfg), bool(saved.get("admin")),
                       bool(saved.get("rotate_psk")))
    if plan.errors or fingerprint(plan.ops) != saved["fingerprint"]:
        print(plan_text(plan))
        print("The server or zabbix/config.yaml changed since the plan: nothing applied. Run plan again and show "
              "the new plan.", file=sys.stderr)
        return 3
    st["services_by_name"] = {s["name"]: s["serviceid"] for s in st.get("services") or []}
    st["items_by_key"] = {(i["hostid"], i["key_"]): i["itemid"] for i in st.get("cert_items") or []}
    res = Resolver(c, st, cfg)
    try:
        for o in plan.ops:                 # every ID ours (GitHub issue #362), every secret resolvable (and every
            check_ids(o, plan)             # PSK valid) before the first write
            for s in plan_secrets([o]):
                res.secret(s)
            check_psk(o, res)
    except PlanError as e:
        raise hmlib.ConfigError(f"{e}: nothing was applied") from None
    done, applied = 0, []
    for o in plan.ops:
        client = admin_c if o["admin"] else c
        try:
            params = res(o["params"])
            result = client.call(o["method"], params)
            res.created(o, result)
            if o["action"] == "create":
                zbx_objects.after_create(o, result, client, cfg, st.get("_refs"))
        except (zbxlib.ZabbixError, KeyError, PlanError, hmlib.ConfigError) as e:
            print(f"  FAILED {o['kind']} {o['target']} ({o['method']}): {e}", file=sys.stderr)
            print(f"Applied {done} of {len(plan.ops)} change(s); the rest was not tried. Run plan again.",
                  file=sys.stderr)
            return 1
        done += 1
        applied.append((o, result))
        print(f"  done {o['kind']} {o['target']}: {'; '.join(o['changes'])}")
    path.unlink(missing_ok=True)
    print(f"Applied {done} change(s); removed {a.plan_file}. Refresh: zabbix_api.py discover")
    for n in zbx_lld.macro_notes(c, plan, st):
        print(f"  note: {n}")
    problems = zbx_objects.verify(applied, admin_c or c, st.get("_refs")) if st.get("_refs") is not None else []
    for p in problems:
        print(f"  VERIFY: {p}", file=sys.stderr)
    if problems:
        print("Some references did not survive the apply (the object doesn't exist, or the owner can't see it): "
              "fix zabbix/config.yaml or the rights, then plan again.", file=sys.stderr)
        return 1
    return 0


# --------------------------------------------------------------------------- init-config

def cmd_init_config(a, cfg) -> int:
    """zabbix/config.yaml from what the server has now for the managed, matched hosts, so the first plan shows no
    changes. Groups and templates as they are; tags and macros only when --with-tags/--with-macros (secret macros
    are left out: their values never leave Zabbix). Hosts that use PSK get `encryption:` (connect and accept only).
    `--with KINDS` (GitHub issue #247) adds objects.<kind> from the server too; on an existing config.yaml it sets
    only those sections, comments and the rest kept."""
    import zabbix_api
    root = Path(cfg["_root"])
    target = root / CONFIG
    kinds = zbx_objects.parse_kinds(a.with_kinds) if getattr(a, "with_kinds", None) else []
    access = [k for k in kinds if zbx_objects.SPECS[k]["access"]]
    if access and not zbx_objects.manage_access(cfg):
        if a.with_kinds.strip() != "all":
            raise hmlib.ConfigError(f"{', '.join(access)}: managed only with zabbix.manage_access: true (the user's "
                                    "yes first); `export --objects` shows them read-only")
        kinds = [k for k in kinds if k not in access]
    objects, notes = zbx_objects.gather(cfg, kinds, bool(getattr(a, "admin", False))) if kinds else ({}, [])
    for n in notes:
        print(f"  note: {n}")
    if target.exists() and kinds and not a.force:
        if a.dry_run:
            print(json_to_yaml({"objects": objects}))
            return 0
        added = set_objects(target, objects)
        for kind, names in added.items():   # what to keep or remove (GitHub issue #257)
            shown = ", ".join(names[:40]) + (f" and {len(names) - 40} more" if len(names) > 40 else "")
            print(f"  objects.{kind}: " + (f"{len(names)} new: {shown}" if names else "nothing new"))
        print(f"Set objects {', '.join(objects) or '(none found)'} in {CONFIG}. Remove the entries of objects "
              "that aren't yours, then `zabbix_api.py plan --admin` (expect no changes) and commit.")
        return 0
    if target.exists() and not a.force:
        raise hmlib.ConfigError(f"{CONFIG} exists: edit it, `--with KINDS` to add objects from the server, or "
                                "--force to rewrite it from the server")
    c = zbxlib.connect(cfg, "ro")
    z = zbxlib.settings(cfg)
    scope = zbxlib.Scope(z)
    inv = zabbix_api.inventory(root, cfg)
    hosts = zbxlib.read_hosts(c)
    m = zbxlib.match_hosts(z, inv, hosts, hmlib.get(cfg, "site.domain") or "")
    out_hosts, groups = {}, set()
    for name, zh in sorted(m.pairs.items()):
        if not scope.host_managed(zh, True):
            continue
        e = {"groups": [g for g in zbxlib.host_group_names(zh) if scope.host_group(g)],
             "templates": [t["host"] for t in zh.get("parentTemplates") or []]}
        groups |= {g for g in e["groups"] if scope.own_group(g)}
        if a.with_tags:
            e["tags"] = {t["tag"]: t["value"] for t in zh.get("tags") or [] if t["tag"] != zbxlib.MANAGED_TAG}
        if a.with_macros:
            e["macros"] = {mm["macro"]: mm.get("value", "") for mm in zh.get("macros") or [] if str(mm.get("type")) != "1"}
        enc = init_encryption(zh)
        if enc:
            e["encryption"] = enc
        out_hosts[name] = e
    data = {"host_groups": sorted(groups), "template_groups": [], "profiles": {}, "wrappers": {}, "hosts": out_hosts,
            "web": [], "services": [], "slas": []}
    if objects:
        data["objects"] = objects
    text = HEADER + json_to_yaml(data)
    if a.dry_run:
        print(text)
        return 0
    target.parent.mkdir(exist_ok=True)
    hmlib.atomic_write(target, text)
    print(f"Wrote {CONFIG}: {len(out_hosts)} managed host(s), {len(groups)} own group(s). Check it with "
          "`zabbix_api.py plan` (expect few or no changes), then commit.")
    return 0


def set_objects(path: Path, objects: dict) -> dict[str, list[str]]:
    """objects.<kind> sections set in an existing config.yaml (GitHub issue #257): each kind rendered as block YAML
    and spliced in as text (its old block replaced, or appended under objects:), so every other line stays
    byte-identical, comments and their spacing included. The result is read back and must equal the intended data;
    if the splice can't place a kind, yq sets that kind instead (block style; it re-emits the file once).
    Returns {kind: names of the entries that are new in the file}."""
    text = path.read_text()
    data = yaml_data(text, path.name)
    added = {}
    for kind, entries in objects.items():
        old = (data.get("objects") or {}).get(kind) if isinstance(data.get("objects"), dict) else None
        text, data = put_kind(text, data, kind, entries, path.name)
        added[kind] = new_names(kind, old, entries)
    hmlib.atomic_write(path, text)
    return added


def format_objects(path: Path) -> tuple[str, list[str]]:
    """(new text, kinds rewritten): every objects.<kind> written as one flow collection (`user: [{…}, …]`, what yq
    wrote before 0.75.0) in block style, the same data; nothing else changes (GitHub issue #257)."""
    text = path.read_text()
    data = yaml_data(text, path.name)
    objs = data.get("objects") if isinstance(data.get("objects"), dict) else {}
    lines = text.splitlines(keepends=True)
    span = _objects_span(lines)
    kinds = []
    if span:
        ind = _kind_indent(lines, *span)
        for kind in objs:
            k = _kind_span(lines, span, ind, kind)
            if k and re.match(rf" *{re.escape(kind)}:[ \t]+[\[{{]", lines[k[0]]):
                kinds.append(kind)
    for kind in kinds:
        text, data = put_kind(text, data, kind, objs[kind], path.name)
    return text, kinds


_OBJECTS_LINE = re.compile(r"objects:[ \t]*(#.*)?\n?")


def _content(ln: str) -> bool:
    s = ln.strip()
    return bool(s) and not s.startswith("#")


def _indent(ln: str) -> int:
    return len(ln) - len(ln.lstrip(" "))


def _objects_span(lines: list[str]) -> tuple[int, int] | None:
    """(index of the top-level `objects:` line, end of its block); None without a block-style objects key."""
    i = next((n for n, ln in enumerate(lines) if _OBJECTS_LINE.fullmatch(ln)), None)
    if i is None:
        return None
    return i, next((n for n in range(i + 1, len(lines)) if _content(lines[n]) and _indent(lines[n]) == 0), len(lines))


def _kind_indent(lines: list[str], start: int, end: int) -> int:
    return next((_indent(lines[n]) for n in range(start + 1, end) if _content(lines[n])), 2)


def _kind_span(lines: list[str], span: tuple[int, int], ind: int, kind: str) -> tuple[int, int] | None:
    """(first, end) lines of objects.<kind>: its key line and everything indented deeper (or a `- ` item at its
    indent); trailing blank lines and comments at its indent or less stay outside."""
    key = re.compile(rf" {{{ind}}}{re.escape(kind)}:(?:[ \t]|\n|$)")
    start = next((n for n in range(span[0] + 1, span[1]) if key.match(lines[n])), None)
    if start is None:
        return None
    end = next((n for n in range(start + 1, span[1]) if _content(lines[n]) and (
        _indent(lines[n]) < ind or (_indent(lines[n]) == ind and not re.match(r"-(?: |$)", lines[n].lstrip())))),
        span[1])
    while end - 1 > start and not _content(lines[end - 1]) and (not lines[end - 1].strip()
                                                                 or _indent(lines[end - 1]) <= ind):
        end -= 1
    return start, end


def splice_kind(text: str, kind: str, entries) -> str | None:
    """The text with objects.<kind> as block YAML, every other line unchanged; None if it can't be placed."""
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    span = _objects_span(lines)
    if span is None:
        if any(re.match(r"objects\s*:", ln) for ln in lines):
            return None                    # objects: in flow style or with a value: yq sets it
        span = (len(lines), len(lines) + 1)
        lines.append("objects:\n")
    ind = _kind_indent(lines, *span)
    new = [" " * ind + ln if ln else ln for ln in json_to_yaml({kind: entries}).splitlines(keepends=True)]
    k = _kind_span(lines, span, ind, kind)
    if k:
        tail = re.match(rf" *{re.escape(kind)}:([ \t]+#.*)$", lines[k[0]].rstrip("\n"))
        if tail and new[0].rstrip("\n").endswith(":"):
            new[0] = new[0].rstrip("\n") + tail.group(1) + "\n"   # a comment on the key line stays
        lines[k[0]:k[1]] = new
    else:
        at = max(n for n in range(span[0], min(span[1], len(lines)))
                 if n == span[0] or (lines[n].strip() and (_content(lines[n]) or _indent(lines[n]) > 0))) + 1
        lines[at:at] = new
    return "".join(lines)


def put_kind(text: str, data: dict, kind: str, entries, name: str) -> tuple[str, dict]:
    """(text, its data) with objects.<kind> = entries: spliced as block YAML, else through yq; read back either way."""
    import subprocess
    want = json.loads(json.dumps(data))
    if not isinstance(want.get("objects"), dict):
        want["objects"] = {}
    want["objects"][kind] = json.loads(json.dumps(entries))
    out = splice_kind(text, kind, entries)
    if out is not None and _same(out, want):
        return out, want
    env = {**os.environ, "HM_KIND": kind, "HM_VALUE": json.dumps(entries)}
    r = subprocess.run([hmlib.yq_bin(), '.objects[strenv(HM_KIND)] = env(HM_VALUE) | '
                        '(.objects[strenv(HM_KIND)] | ...) style=""', "-"], input=text, env=env,
                       capture_output=True, text=True, timeout=hmlib.YQ_TIMEOUT)
    if r.returncode != 0:
        raise hmlib.ConfigError(f"yq could not set objects.{kind} in {name}: {r.stderr.strip()}")
    if not _same(r.stdout, want):
        raise hmlib.ConfigError(f"objects.{kind} in {name} did not read back as written: nothing changed")
    return r.stdout, want


def _same(text: str, want: dict) -> bool:
    try:
        return yaml_data(text, "") == want
    except hmlib.ConfigError:
        return False


def yaml_data(text: str, name: str) -> dict:
    """A YAML text's data, through `yq -o=json`."""
    import subprocess
    r = subprocess.run([hmlib.yq_bin(), "-o=json", ".", "-"], input=text, capture_output=True, text=True,
                       timeout=hmlib.YQ_TIMEOUT)
    if r.returncode != 0:
        raise hmlib.ConfigError(f"{name} is not valid YAML: {r.stderr.strip()}")
    d = json.loads(r.stdout or "null")
    return d if isinstance(d, dict) else {}


def new_names(kind: str, old, entries) -> list[str]:
    """The names of the entries of a kind that the file didn't have (a singleton kind: [kind] when it is new)."""
    if not isinstance(entries, list):
        return [] if old else [kind]
    spec = zbx_objects.SPECS.get(kind) or {"conf": None}

    def name(e):
        if not isinstance(e, dict):
            return None
        n = zbx_objects.entry_ident(spec, e)
        return n and n + (f" on {e['host']}" if isinstance(e.get("host"), str) else "")
    have = {name(e) for e in old} if isinstance(old, list) else set()
    return [hmlib.clean(n, 120) for n in map(name, entries) if n and n not in have]


def init_encryption(zh: dict) -> dict | None:
    """connect/accept of a host that uses PSK, for init-config (never an identity or PSK: Zabbix doesn't return
    them). Hosts without PSK, or with a certificate (not managed here), get no entry."""
    try:
        c, a = int(zh.get("tls_connect") or 1), int(zh.get("tls_accept") or 1)
    except (TypeError, ValueError):
        return None
    if c == 4 or a & 4 or (c != 2 and not a & 2):
        return None
    return {"connect": TLS_NAMES[c], "accept": [TLS_NAMES[b] for b in (1, 2) if a & b]}


HEADER = """# Zabbix monitoring as data (references/monitoring.md). `zabbix_api.py plan` shows the difference to the server,
# `apply` makes it, after the user's yes. Only what is listed here is managed; a key that is present is managed
# exactly (templates: = all linked templates), a key left out is left alone. Secret values: {secret: <name>}
# (a kind env secret in homelab.yaml), never the value itself.
"""


def json_to_yaml(data) -> str:
    """YAML through yq (keeps the file readable and valid)."""
    import subprocess
    r = subprocess.run([hmlib.yq_bin(), "-P", "-o=yaml", "."], input=json.dumps(data), capture_output=True, text=True,
                       timeout=hmlib.YQ_TIMEOUT)
    if r.returncode != 0:
        raise hmlib.ConfigError(f"yq could not write YAML: {r.stderr.strip()}")
    return r.stdout


def add_parsers(sub):
    p = sub.add_parser("plan")
    p.add_argument("--out")
    p.add_argument("--admin", action="store_true")
    p.add_argument("--rotate-psk", action="store_true",
                   help="write PSK identity and PSK again wherever encryption uses PSK (Zabbix never returns them)")
    p = sub.add_parser("apply")
    p.add_argument("plan_file")
    p = sub.add_parser("init-config")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force", action="store_true")
    p.add_argument("--with-tags", action="store_true")
    p.add_argument("--with-macros", action="store_true")
    p.add_argument("--with", dest="with_kinds", metavar="KINDS",
                   help="also objects.<kind> from the server (comma-separated kinds, or all)")
    p.add_argument("--admin", action="store_true", help="read Super admin kinds with the admin token (read-only)")
    p = sub.add_parser("format-objects", help="rewrite objects.<kind> written as one flow line in block style")
    p.add_argument("--dry-run", action="store_true")


def cmd_format_objects(a, cfg) -> int:
    """objects.<kind> written as one flow line (init-config --with before 0.75.0) rewritten in block style, the
    data and every other line unchanged (GitHub issue #257). Offline: reads and writes zabbix/config.yaml only."""
    target = Path(cfg["_root"]) / CONFIG
    if not target.is_file():
        raise hmlib.ConfigError(f"No {CONFIG}")
    before = target.read_text()
    text, kinds = format_objects(target)
    if not kinds:
        print(f"{CONFIG}: no objects.<kind> in flow style, nothing to do.")
        return 0
    if yaml_data(text, CONFIG.name) != yaml_data(before, CONFIG.name):
        raise hmlib.ConfigError(f"the rewrite of {CONFIG} would change its data: nothing written")
    for kind in kinds:
        print(f"  objects.{kind}: block style")
    if a.dry_run:
        print(f"Would rewrite {len(kinds)} kind(s) in {CONFIG} (the data stays the same); without --dry-run it writes.")
        return 0
    hmlib.atomic_write(target, text)
    print(f"Rewrote {len(kinds)} kind(s) in {CONFIG} in block style; `yq -o=json` of the file is unchanged. Review "
          "`git diff`, then commit.")
    return 0


HANDLERS = {"plan": cmd_plan, "apply": cmd_apply, "init-config": cmd_init_config,
            "format-objects": cmd_format_objects}
