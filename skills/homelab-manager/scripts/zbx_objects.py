"""Every Zabbix object as data: `objects.<kind>` in zabbix/config.yaml, planned and applied (GitHub issue #247).

One engine for all kinds, driven by the spec table SPECS: how a kind is read, which token writes it, what its
identity is, which lists compare in any order, what is destructive or needs `confirm: true`. References to other
objects are written by name and resolved at plan time (RefIndex), so the config never holds raw ids:

    {hostgroup: Home}  {host: web1}  {template: Home Linux}  {item: system.cpu.util, host: web1}
    {graph: CPU, host: web1}  {map: Site}  {user: alice}  {usergroup: Ops}  {image: Server_(96)}  …

(a mapping with exactly one such key, plus `host:` for items, graphs, triggers and the like). `{secret: <name>}`
puts a keychain secret in (compared never, `rotate: true` forces a write) and `{file: <path>}` a repo file as
base64 (images). Kinds:

- frontend: dashboard (pages, widgets; fields by name with references; `share:` by user and user-group name;
  `generate: site_overview` builds the pages from zabbix.site_groups), templatedashboard, map, image, iconmap,
  valuemap (on a template or host), report (scheduled reports)
- infrastructure: proxy, proxygroup, settings and housekeeping (one object each), script (always destructive),
  connector, correlation, module; and the earlier action, mediatype, drule, regexp
- data collection on managed hosts: item, trigger, graph, discoveryrule, itemprototype, triggerprototype,
  graphprototype, hostprototype (`host:`, and `rule:` the LLD rule's key for prototypes)
- access, only with zabbix.manage_access: true: user, usergroup, role, token, authentication, userdirectory, mfa

Reads and plans change nothing. Apply goes through zbx_sync.cmd_apply (fingerprint, ids checked against the plan).
"""
from __future__ import annotations

import base64
import copy
import re
import subprocess
from pathlib import Path

import hmlib
import zbxlib

ANY = object()        # a value the comparison accepts whatever the server has (a write-only secret)
CHANGED = "\0changed"  # a value that never equals the server's (an object this apply creates first, rotate: true)

# --------------------------------------------------------------------------- references

# kind → (API, id field, name field, qualified by a host or template)
REFS = {
    "hostgroup": ("hostgroup", "groupid", "name", False),
    "templategroup": ("templategroup", "groupid", "name", False),
    "host": ("host", "hostid", "host", False),
    "template": ("template", "templateid", "host", False),
    "item": ("item", "itemid", "key_", True),
    "item_prototype": ("itemprototype", "itemid", "key_", True),
    "lld": ("discoveryrule", "itemid", "key_", True),
    "graph": ("graph", "graphid", "name", True),
    "graph_prototype": ("graphprototype", "graphid", "name", True),
    "trigger": ("trigger", "triggerid", "description", True),
    "valuemap": ("valuemap", "valuemapid", "name", True),
    "map": ("map", "sysmapid", "name", False),
    "service": ("service", "serviceid", "name", False),
    "sla": ("sla", "slaid", "name", False),
    "user": ("user", "userid", "username", False),
    "usergroup": ("usergroup", "usrgrpid", "name", False),
    "role": ("role", "roleid", "name", False),
    "action": ("action", "actionid", "name", False),
    "mediatype": ("mediatype", "mediatypeid", "name", False),
    "proxy": ("proxy", "proxyid", "name", False),
    "proxy_group": ("proxygroup", "proxy_groupid", "name", False),
    "image": ("image", "imageid", "name", False),
    "iconmap": ("iconmap", "iconmapid", "name", False),
    "script": ("script", "scriptid", "name", False),
    "dashboard": ("dashboard", "dashboardid", "name", False),
    "mfa": ("mfa", "mfaid", "name", False),
    "userdirectory": ("userdirectory", "userdirectoryid", "name", False),
    "drule": ("drule", "druleid", "name", False),
}
# dashboard widget field types (Zabbix 7.0): 0 integer, 1 string, then one per referenced object
FIELD_TYPES = {"hostgroup": "2", "host": "3", "item": "4", "item_prototype": "5", "graph": "6",
               "graph_prototype": "7", "map": "8", "service": "9", "sla": "10", "user": "11", "action": "12",
               "mediatype": "13"}
FIELD_KINDS = {v: k for k, v in FIELD_TYPES.items()}
PERMISSIONS = {"read": "2", "read-only": "2", "ro": "2", "read-write": "3", "rw": "3"}


class RefError(Exception):
    pass


def ref_of(v) -> tuple[str, str, str | None] | None:
    """(kind, name, host) when v is a reference written by name, else None."""
    if not isinstance(v, dict) or not v:
        return None
    keys = set(v)
    if keys == {"host"}:
        kind = "host"
    else:
        rest = keys - {"host"}
        if len(rest) != 1:
            return None
        kind = next(iter(rest))
        if kind not in REFS or ("host" in keys and not REFS[kind][3]):
            return None
    name = v[kind]
    if isinstance(name, (dict, list)) or name is None:
        return None
    host = v.get("host") if kind != "host" else None
    if host is not None and isinstance(host, (dict, list)):
        return None
    return kind, str(name), None if host is None else str(host)


def encode(v, root: Path | None = None, default_host: str | None = None):
    """Config values → plan values: references → {"$ref": kind, "name": …, "host": …}, {secret} → {"$secret"},
    {file} → base64. Everything else as it is."""
    if isinstance(v, dict):
        if "secret" in v and set(v) <= {"secret", "rotate"}:
            out = {"$secret": str(v["secret"])}
            if v.get("rotate"):
                out["rotate"] = True
            return out
        if set(v) == {"file"} and root is not None:
            p = (Path(root) / str(v["file"])).resolve()
            if not str(p).startswith(str(Path(root).resolve())):
                raise RefError(f"file {v['file']!r} is outside the repository")
            try:
                return base64.b64encode(p.read_bytes()).decode()
            except OSError as e:
                raise RefError(f"file {v['file']!r}: {e.strerror}") from None
        r = ref_of(v)
        if r:
            kind, name, host = r
            out = {"$ref": kind, "name": name}
            if REFS[kind][3]:
                if not (host or default_host):
                    raise RefError(f"{{{kind}: {name}}} needs host: (the host or template it is on)")
                out["host"] = host or default_host
            return out
        return {k: encode(x, root, default_host) for k, x in v.items()}
    if isinstance(v, list):
        return [encode(x, root, default_host) for x in v]
    return v


class RefIndex:
    """Name ↔ id of the objects references point at, read on first use (one .get per kind and host), plus the
    objects this plan creates (pending) and, at apply, their new ids."""

    def __init__(self, client: zbxlib.Client, aliases: dict[str, str] | None = None):
        self.c = client
        self.aliases = aliases or {}    # inventory name → Zabbix technical name
        self.tables: dict[tuple, dict[str, list[str]]] = {}
        self.pending: set[tuple] = set()
        self.new: dict[tuple, str] = {}

    def _rows(self, kind: str, hostid: str | None):
        api, idf, field, qualified = REFS[kind]
        params = {"output": [idf, field] + (["name"] if kind == "host" else [])}
        if qualified:
            params["hostids"] = [hostid]
            if kind in ("item", "graph", "trigger"):
                params["templated"] = None
        if kind == "image":
            params = {"output": [idf, field]}
        return self.c.call(f"{api}.get", params) or []

    def table(self, kind: str, hostid: str | None = None) -> dict[str, list[str]]:
        key = (kind, hostid)
        if key not in self.tables:
            api, idf, field, _ = REFS[kind]
            t: dict[str, list[str]] = {}
            for row in self._rows(kind, hostid):
                if hostid and str(row.get("hostid") or hostid) != str(hostid):
                    continue
                t.setdefault(str(row.get(field)), []).append(str(row[idf]))
                if kind == "host" and row.get("name") and row.get("name") != row.get(field):
                    t.setdefault("\0" + str(row["name"]), []).append(str(row[idf]))
            self.tables[key] = t
        return self.tables[key]

    def host_id(self, name: str) -> str | None:
        """A host or template by technical name, visible name or inventory name."""
        name = self.aliases.get(name, name)
        if ("host", name, None) in self.new:
            return self.new[("host", name, None)]
        for kind in ("host", "template"):
            t = self.table(kind)
            ids = t.get(name) or (t.get("\0" + name) if kind == "host" else None)
            if ids and len(ids) > 1:
                raise RefError(f"{kind} {name!r} is ambiguous ({len(ids)} objects)")
            if ids:
                return ids[0]
        return None

    def lookup(self, kind: str, name: str, host: str | None = None) -> str | None:
        if kind == "host":
            return self.host_id(name)
        hkey = self.aliases.get(host, host) if host else None
        if (kind, name, hkey) in self.new:
            return self.new[(kind, name, hkey)]
        hostid = None
        if REFS[kind][3]:
            hostid = self.host_id(host or "")
            if hostid is None:
                return None
        ids = self.table(kind, hostid).get(name)
        if ids and len(ids) > 1:
            raise RefError(f"{kind} {name!r} is ambiguous ({len(ids)} objects)")
        return ids[0] if ids else None

    def name_of(self, kind: str, ident: str, hostid: str | None = None) -> str | None:
        for name, ids in self.table(kind, hostid).items():
            if str(ident) in ids and not name.startswith("\0"):
                return name
        return None

    def describe(self, kind: str, ident: str) -> tuple[str, str | None] | None:
        """(name, host name or None) of an object by id: the reverse of lookup, for export."""
        api, idf, field, qualified = REFS[kind]
        if not qualified:
            name = self.name_of(kind, ident)
            return (name, None) if name is not None else None
        rows = self.c.call(f"{api}.get", {"output": [idf, field, "hostid"], f"{idf}s": [ident],
                                          "selectHosts": ["host"]}) or []
        row = next((r for r in rows if str(r.get(idf)) == str(ident)), None)
        if row is None:
            return None
        hosts = row.get("hosts") or []
        host = hosts[0].get("host") if hosts else None
        if host is None and row.get("hostid"):
            host = self.name_of("host", str(row["hostid"])) or self.name_of("template", str(row["hostid"]))
        return str(row.get(field)), host

    def add_pending(self, kind: str, name: str, host: str | None = None):
        self.pending.add((kind, name, self.aliases.get(host, host) if host else None))

    def created(self, kind: str, name: str, ident: str, host: str | None = None):
        self.new[(kind, name, self.aliases.get(host, host) if host else None)] = str(ident)


def resolve(v, index: RefIndex, missing: list[str]):
    """Plan values → API values. For a comparison, secrets are ANY (rotate: CHANGED) and a reference to an object
    this plan creates is CHANGED; an unknown reference is added to `missing`."""
    if isinstance(v, dict):
        if "$secret" in v:
            return CHANGED if v.get("rotate") else ANY
        if "$ref" in v:
            kind, name, host = v["$ref"], v["name"], v.get("host")
            try:
                ident = index.lookup(kind, name, host)
            except RefError as e:
                missing.append(str(e))
                return CHANGED
            if ident is None:
                hkey = index.aliases.get(host, host) if host else None
                if (kind, name, hkey) not in index.pending:
                    missing.append(f"no {kind} {name!r}" + (f" on {host}" if host else ""))
                return CHANGED
            return ident
        return {k: resolve(x, index, missing) for k, x in v.items()}
    if isinstance(v, list):
        return [resolve(x, index, missing) for x in v]
    return v


# --------------------------------------------------------------------------- the spec table

def _s(api, idf, token="admin", **kw) -> dict:
    return {"api": api, "idf": idf, "token": token, "name": kw.pop("name", "name"), "conf": kw.pop("conf", None),
            "get": kw.pop("get", {}), "result": kw.pop("result", f"{idf}s" if idf else None), "scope": kw.pop("scope", None),
            "unordered": frozenset(kw.pop("unordered", ())), "readonly": frozenset(kw.pop("readonly", ())),
            "reverse": kw.pop("reverse", {}), "access": kw.pop("access", False), "confirm": kw.pop("confirm", False),
            "destructive": kw.pop("destructive", False), "singleton": kw.pop("singleton", False),
            "ref": kw.pop("ref", None), "share": kw.pop("share", False), "verify": kw.pop("verify", False),
            "owner": kw.pop("owner", "hostid"), "inherits": kw.pop("inherits", False), **kw}


DASH_UNORDERED = (("pages", "*", "widgets"), ("pages", "*", "widgets", "*", "fields"), ("users",), ("userGroups",))
_OPS = ("operations", "recovery_operations", "update_operations")
_ACTION_UNORDERED = (("filter", "conditions"), *((o,) for o in _OPS),
                     *((o, "*", sub) for o in _OPS for sub in ("opmessage_grp", "opmessage_usr", "opcommand_hst",
                                                               "opcommand_grp", "opgroup", "optemplate",
                                                               "opconditions", "optag", "opinventory")))
_COMMON_RO = ("uuid", "templateid", "flags", "state", "error", "lastclock", "lastns", "lastvalue", "prevvalue",
              "lastlogsize", "mtime", "lastaccess", "version", "compatibility", "lastchange", "value",
              "evaltype_formula", "eval_formula", "discover_state", "itemDiscovery", "parent_itemid",
              "interfaceid", "hostid", "ruleid", "hosts", "discoveryRule")

SPECS: dict[str, dict] = {
    # frontend (#247 phases 2 and 3)
    "image": _s("image", "imageid", get={"select_image": True}, ref="image"),
    "iconmap": _s("iconmap", "iconmapid", get={"selectMappings": "extend"}, ref="iconmap",
                  readonly=("mappings.*.iconmappingid", "mappings.*.iconmapid"),
                  reverse={("default_iconid",): "image", ("mappings", "*", "iconid"): "image"}),
    "valuemap": _s("valuemap", "valuemapid", "rw", scope="hosttemplate", ref="valuemap", get={"selectMappings": "extend"}),
    "map": _s("map", "sysmapid", get={"selectSelements": "extend", "selectLinks": "extend", "selectUsers": "extend",
                                      "selectUserGroups": "extend", "selectShapes": "extend",
                                      "selectLines": "extend", "selectUrls": "extend"},
              ref="map", share=True, unordered=(("users",), ("userGroups",), ("urls",)),
              readonly=("userid", "selements.*.sysmapid", "links.*.linkid", "links.*.sysmapid",
                        "shapes.*.sysmap_shapeid", "shapes.*.sysmapid", "lines.*.sysmap_shapeid",
                        "lines.*.sysmapid", "urls.*.sysmapurlid", "urls.*.sysmapid", "selements.*.permission"),
              reverse={("selements", "*", "elements", "*", "hostid"): "host",
                       ("selements", "*", "elements", "*", "groupid"): "hostgroup",
                       ("selements", "*", "elements", "*", "sysmapid"): "map",
                       ("selements", "*", "elements", "*", "triggerid"): "trigger",
                       ("selements", "*", "iconid_off"): "image", ("selements", "*", "iconid_on"): "image",
                       ("selements", "*", "iconid_disabled"): "image",
                       ("selements", "*", "iconid_maintenance"): "image", ("backgroundid",): "image",
                       ("iconmapid",): "iconmap", ("users", "*", "userid"): "user",
                       ("userGroups", "*", "usrgrpid"): "usergroup"}),
    "dashboard": _s("dashboard", "dashboardid", get={"selectPages": "extend", "selectUsers": "extend",
                                                     "selectUserGroups": "extend"},
                    ref="dashboard", share=True, verify=True, unordered=DASH_UNORDERED,
                    readonly=("userid", "pages.*.dashboard_pageid", "pages.*.widgets.*.widgetid"),
                    reverse={("users", "*", "userid"): "user", ("userGroups", "*", "usrgrpid"): "usergroup"}),
    "templatedashboard": _s("templatedashboard", "dashboardid", "rw", scope="template", verify=True, owner="templateid",
                            get={"selectPages": "extend"}, unordered=DASH_UNORDERED[:2],
                            readonly=("templateid", "pages.*.dashboard_pageid", "pages.*.widgets.*.widgetid")),
    "report": _s("report", "reportid", get={"selectUsers": "extend", "selectUserGroups": "extend"},
                 unordered=(("users",), ("user_groups",)), readonly=("state", "lastsent", "info"),
                 reverse={("dashboardid",): "dashboard", ("userid",): "user", ("users", "*", "userid"): "user",
                          ("users", "*", "access_userid"): "user", ("user_groups", "*", "usrgrpid"): "usergroup",
                          ("user_groups", "*", "access_userid"): "user"}),
    # infrastructure (phase 4)
    "proxygroup": _s("proxygroup", "proxy_groupid", ref="proxy_group", readonly=("state",)),
    "proxy": _s("proxy", "proxyid", ref="proxy", reverse={("proxy_groupid",): "proxy_group"},
                readonly=("lastaccess", "version", "compatibility", "state", "auto_compress", "tls_psk_identity",
                          "tls_psk")),
    "settings": _s("settings", None, singleton=True,
                   reverse={("alert_usrgrpid",): "usergroup", ("discovery_groupid",): "hostgroup"}),
    "housekeeping": _s("housekeeping", None, singleton=True, readonly=("compression_availability",)),
    "script": _s("script", "scriptid", destructive=True, ref="script",
                 reverse={("groupid",): "hostgroup", ("usrgrpid",): "usergroup"}),
    "connector": _s("connector", "connectorid", get={"selectTags": "extend"}, unordered=(("tags",),),
                    readonly=("token",)),
    "correlation": _s("correlation", "correlationid", get={"selectFilter": "extend", "selectOperations": "extend"},
                      unordered=(("filter", "conditions"), ("operations",))),
    "module": _s("module", "moduleid", name="id", conf="id", readonly=("relative_path",)),
    # global objects since 0.65.0 (GitHub issue #174)
    "action": _s("action", "actionid", get={"selectFilter": "extend", "selectOperations": "extend",
                                            "selectRecoveryOperations": "extend",
                                            "selectUpdateOperations": "extend"},
                 unordered=_ACTION_UNORDERED, ref="action"),
    "mediatype": _s("mediatype", "mediatypeid", ref="mediatype"),
    "drule": _s("drule", "druleid", get={"selectDChecks": "extend"}, ref="drule"),
    "regexp": _s("regexp", "regexpid", get={"selectExpressions": "extend"}),
    # data collection on managed hosts (phase 5)
    "item": _s("item", "itemid", "rw", name="key_", conf="key", scope="host", inherits=True, ref="item",
               get={"selectTags": "extend", "selectPreprocessing": "extend"}, unordered=(("tags",),),
               reverse={("valuemapid",): "valuemap", ("master_itemid",): "item"}),
    "trigger": _s("trigger", "triggerid", "rw", name="description", scope="host", inherits=True, ref="trigger",
                  get={"selectTags": "extend", "selectDependencies": ["triggerid"], "expandExpression": True,
                       "selectHosts": ["hostid"]},
                  unordered=(("tags",), ("dependencies",)), readonly=("functions", "lastchange", "value")),
    "graph": _s("graph", "graphid", "rw", scope="host", inherits=True, ref="graph",
                get={"selectGraphItems": "extend", "selectHosts": ["hostid"]},
                readonly=("gitems.*.gitemid", "gitems.*.graphid")),
    "discoveryrule": _s("discoveryrule", "itemid", "rw", name="key_", conf="key", scope="host", result="itemids",
                        ref="lld",
                        inherits=True, get={"selectFilter": "extend", "selectLLDMacroPaths": "extend",
                                            "selectPreprocessing": "extend", "selectOverrides": "extend"},
                        unordered=(("filter", "conditions"),)),
    "itemprototype": _s("itemprototype", "itemid", "rw", name="key_", conf="key", scope="rule", result="itemids",
                        ref="item_prototype",
                        inherits=True, get={"selectTags": "extend", "selectPreprocessing": "extend",
                                            "selectDiscoveryRule": ["itemid"]}, unordered=(("tags",),)),
    "triggerprototype": _s("triggerprototype", "triggerid", "rw", name="description", scope="rule",
                           result="triggerids", inherits=True,
                           get={"selectTags": "extend", "expandExpression": True, "selectDiscoveryRule": ["itemid"]},
                           unordered=(("tags",),), readonly=("functions",)),
    "graphprototype": _s("graphprototype", "graphid", "rw", scope="rule", result="graphids", inherits=True,
                         ref="graph_prototype",
                         get={"selectGraphItems": "extend", "selectDiscoveryRule": ["itemid"]},
                         readonly=("gitems.*.gitemid", "gitems.*.graphid")),
    "hostprototype": _s("hostprototype", "hostid", "rw", name="host", scope="rule", result="hostids", inherits=True,
                        get={"selectGroupLinks": "extend", "selectTemplates": ["templateid"],
                             "selectTags": "extend", "selectMacros": "extend", "selectDiscoveryRule": ["itemid"]},
                        unordered=(("groupLinks",), ("templates",), ("tags",), ("macros",))),
    # access (phase 6): only with zabbix.manage_access: true
    "usergroup": _s("usergroup", "usrgrpid", access=True, ref="usergroup",
                    get={"selectUsers": ["userid"], "selectHostGroupRights": ["id", "permission"],
                         "selectTemplateGroupRights": ["id", "permission"], "selectTagFilters": "extend"},
                    unordered=(("users",), ("hostgroup_rights",), ("templategroup_rights",), ("tag_filters",)),
                    reverse={("users", "*", "userid"): "user", ("hostgroup_rights", "*", "id"): "hostgroup",
                             ("templategroup_rights", "*", "id"): "templategroup", ("mfaid",): "mfa",
                             ("userdirectoryid",): "userdirectory"}),
    "role": _s("role", "roleid", access=True, ref="role", get={"selectRules": "extend"}, readonly=("readonly",)),
    "user": _s("user", "userid", name="username", conf="username", access=True, ref="user",
               get={"selectUsrgrps": ["usrgrpid"], "selectMedias": "extend", "selectRole": ["type"]},
               unordered=(("usrgrps",), ("medias",)),
               readonly=("attempt_clock", "attempt_failed", "attempt_ip", "role", "userdirectoryid", "ts_provisioned",
                         "medias.*.mediaid", "medias.*.userid", "passwd"),
               reverse={("roleid",): "role", ("usrgrps", "*", "usrgrpid"): "usergroup",
                        ("medias", "*", "mediatypeid"): "mediatype"}),
    "token": _s("token", "tokenid", access=True, scope="user",
                readonly=("lastaccess", "created_at", "creator_userid", "userid", "token")),
    "authentication": _s("authentication", None, access=True, singleton=True, confirm=True, destructive=True,
                         reverse={("ldap_userdirectoryid",): "userdirectory",
                                  ("disabled_usrgrpid",): "usergroup", ("mfaid",): "mfa"}),
    "userdirectory": _s("userdirectory", "userdirectoryid", access=True, confirm=True, destructive=True,
                        ref="userdirectory", get={"selectProvisionMedia": "extend",
                                                  "selectProvisionGroups": "extend"},
                        readonly=("bind_password",)),
    "mfa": _s("mfa", "mfaid", access=True, confirm=True, destructive=True, ref="mfa", readonly=("client_secret",)),
}
# plan order: what others reference comes first
KIND_ORDER = ("image", "iconmap", "proxygroup", "proxy", "settings", "housekeeping", "regexp", "mediatype", "role",
              "mfa", "userdirectory", "authentication", "usergroup", "user", "token", "script", "drule", "connector",
              "correlation", "module", "valuemap", "discoveryrule", "item", "itemprototype", "trigger",
              "triggerprototype", "graph", "graphprototype", "hostprototype", "action", "map", "dashboard",
              "templatedashboard", "report")
assert set(KIND_ORDER) == set(SPECS)


def token_for(kind: str) -> str:
    """The token that writes a kind (named in the plan): Super admin objects and objects shared by user name need
    the admin token; host- and template-level objects in the managed scope the rw token."""
    return SPECS[kind]["token"]


def manage_access(cfg: dict) -> bool:
    v = hmlib.get(cfg, "zabbix.manage_access")
    return v is True or str(v).lower() in ("true", "yes", "1")


# --------------------------------------------------------------------------- dashboards

def widget_fields(fields, default_host: str | None = None) -> list[dict]:
    """A widget's `fields:` as the API wants them: a mapping is flattened to Zabbix's dotted names
    (`groupids: [{hostgroup: A}]` → groupids.0 type 2; `columns: [{name: Host, data: 2}]` → columns.0.name type 1,
    columns.0.data type 0); a list is taken as API form ({type, name, value})."""
    out: list[dict] = []
    if isinstance(fields, list):
        for f in fields:
            out.append({"type": str(f.get("type", "1")), "name": str(f["name"]),
                        "value": encode(f.get("value"), None, default_host)})
        return out

    def walk(prefix: str, v):
        r = ref_of(v) if isinstance(v, dict) else None
        if r:
            if r[0] not in FIELD_TYPES:
                raise RefError(f"widget field {prefix}: a {r[0]} can't be a widget field")
            out.append({"type": FIELD_TYPES[r[0]], "name": prefix, "value": encode(v, None, default_host)})
        elif isinstance(v, dict) and set(v) == {"type", "value"}:
            out.append({"type": str(v["type"]), "name": prefix, "value": encode(v["value"], None, default_host)})
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(f"{prefix}.{k}" if prefix else str(k), x)
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(f"{prefix}.{i}", x)
        elif isinstance(v, bool):
            out.append({"type": "0", "name": prefix, "value": "1" if v else "0"})
        elif isinstance(v, int):
            out.append({"type": "0", "name": prefix, "value": str(v)})
        else:
            out.append({"type": "1", "name": prefix, "value": "" if v is None else str(v)})
    walk("", fields or {})
    return out


def fields_mapping(fields: list[dict], index: RefIndex | None) -> dict | list:
    """API fields → the config mapping (export); the API list when the names don't nest cleanly."""
    def value_of(f):
        t, value = str(f.get("type")), f.get("value")
        if t == "0" and str(value).lstrip("-").isdigit():
            return int(value)
        if t == "1":
            return str(value)
        if t in FIELD_KINDS and index is not None:
            got = index.describe(FIELD_KINDS[t], str(value))
            if got:
                name, host = got
                return {FIELD_KINDS[t]: name, **({"host": host} if host else {})}
        raise ValueError("not expressible")

    def api_form():
        out = []
        for f in fields:
            try:
                v = value_of(f)
            except (ValueError, RefError, zbxlib.ZabbixError):
                v = f.get("value")
            out.append({"type": int(f.get("type")), "name": f["name"], "value": v})
        return out

    def order(f):
        return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in str(f["name"]).split(".")]
    root: dict = {}
    try:
        for f in sorted(fields, key=order):
            val = value_of(f)
            parts = str(f["name"]).split(".")
            node = root
            for i, p in enumerate(parts):
                last = i == len(parts) - 1
                nxt = None if last else ([] if parts[i + 1].isdigit() else {})
                if isinstance(node, list):
                    if not p.isdigit() or int(p) > len(node) or (last and int(p) < len(node)):
                        raise ValueError("gap or twice")
                    if int(p) == len(node):
                        node.append(val if last else nxt)
                    node = node[int(p)]
                elif isinstance(node, dict) and not p.isdigit():
                    if last:
                        if p in node:
                            raise ValueError("twice")
                        node[p] = val
                    else:
                        node = node.setdefault(p, nxt)
                        if type(node) is not type(nxt):
                            raise ValueError("clash")
                else:
                    raise ValueError("clash")
    except (ValueError, RefError, zbxlib.ZabbixError):
        return api_form()
    try:
        back = widget_fields(root)
    except RefError:
        return api_form()
    if sorted((x["type"], x["name"]) for x in back) != sorted((str(f["type"]), str(f["name"])) for f in fields):
        return api_form()
    return root


def share_params(share, kind: str) -> dict:
    """`share: {users: {alice: read-write}, groups: {Ops: read}}` → users / userGroups by name (admin token: an
    Admin-type user can't see other users)."""
    if not isinstance(share, dict) or set(share) - {"users", "groups"}:
        raise RefError("share is {users: {<user>: read | read-write}, groups: {<user group>: …}}")
    out = {}
    for key, api_key, ref, idf in (("users", "users", "user", "userid"), ("groups", "userGroups", "usergroup",
                                                                        "usrgrpid")):
        if key in share:
            rows = []
            for name, perm in (share[key] or {}).items():
                p = PERMISSIONS.get(str(perm).lower())
                if p is None:
                    raise RefError(f"share.{key}.{name}: read or read-write")
                rows.append({idf: {"$ref": ref, "name": str(name)}, "permission": p})
            out[api_key] = rows
    return out


def encode_pages(pages, default_host: str | None = None) -> list[dict]:
    out = []
    for p in pages or []:
        page = {k: v for k, v in (p or {}).items() if k != "widgets"}
        page["widgets"] = []
        for w in p.get("widgets") or []:
            wd = {k: encode(v, None, default_host) for k, v in w.items() if k != "fields"}
            wd["fields"] = widget_fields(w.get("fields") or {}, default_host)
            page["widgets"].append(wd)
        out.append(page)
    return out


def site_overview(cfg: dict) -> list[dict]:
    """Pages of a per-site overview dashboard from zabbix.site_groups: one with every site (problems by site, host
    availability, open problems), then one per site with the same for its groups."""
    sg = hmlib.get(cfg, "zabbix.site_groups") or {}
    if not isinstance(sg, dict) or not sg:
        raise RefError("generate: site_overview needs zabbix.site_groups in homelab.yaml ({<site>: [host group, …]})")
    labels = {}
    try:
        labels = {s["name"]: s.get("label") or s["name"] for s in hmlib.sites(cfg) if s.get("name")}
    except hmlib.ConfigError:
        pass

    def groups(names):
        return [{"hostgroup": g} for g in names]

    def widgets(title, names):
        return [{"type": "problemsbysv", "name": f"{title}: problems by severity", "x": 0, "y": 0, "width": 48,
                 "height": 5, "fields": {"groupids": groups(names), "show_type": 0, "hide_empty_groups": 1}},
                {"type": "hostavail", "name": f"{title}: host availability", "x": 48, "y": 0, "width": 24,
                 "height": 5, "fields": {"groupids": groups(names), "layout": 0, "only_totals": 1}},
                {"type": "problems", "name": f"{title}: open problems (warning and above)", "x": 0, "y": 5,
                 "width": 72, "height": 10, "fields": {"groupids": groups(names), "severities": [2, 3, 4, 5],
                                                       "show": 3, "show_tags": 3, "show_opdata": 1,
                                                       "show_lines": 25}}]
    every = [g for names in sg.values() for g in names or []]
    pages = [{"name": "All sites", "widgets": widgets("All sites", list(dict.fromkeys(every)))}]
    for site, names in sg.items():
        title = str(labels.get(site) or site)
        pages.append({"name": title, "widgets": widgets(title, list(names or []))})
    return pages


# --------------------------------------------------------------------------- maps

def map_positions(obj: dict) -> dict:
    """A map with element ids replaced by their position (1, 2, …) and links by those positions, so a map compares
    and exports without server ids."""
    obj = copy.deepcopy(obj)
    pos = {}
    for i, el in enumerate(obj.get("selements") or []):
        pos[str(el.get("selementid", i + 1))] = str(i + 1)
        el["selementid"] = str(i + 1)
    for ln in obj.get("links") or []:
        for k in ("selementid1", "selementid2"):
            if k in ln:
                ln[k] = pos.get(str(ln[k]), CHANGED)
    return obj


def map_params_for(params: dict, cur: dict | None) -> dict:
    """Element ids for a write: positions → the server's ids where an element exists, a fresh label where not."""
    params = copy.deepcopy(params)
    server = [str(el.get("selementid")) for el in (cur or {}).get("selements") or []]
    ids = {}
    for i, el in enumerate(params.get("selements") or []):
        label = str(el.get("selementid", i + 1))
        ids[label] = server[i] if i < len(server) else str(i + 1)
        el["selementid"] = ids[label]
    for ln in params.get("links") or []:
        for k in ("selementid1", "selementid2"):
            if k in ln:
                ln[k] = ids.get(str(ln[k]), str(ln[k]))
    return params


# --------------------------------------------------------------------------- reading the server

def read_objects(st: dict, kind: str, client: zbxlib.Client, hostids: list[str] | None = None,
                 ruleids: list[str] | None = None) -> list[dict] | dict:
    """The server's objects of a kind (all of them, or those on the given hosts or templates / LLD rules); filtered
    here too, so a server that ignores a filter can't hand over another host's objects."""
    spec = SPECS[kind]
    cache = st.setdefault("_objects", {})
    key = (kind, tuple(hostids or ()), tuple(ruleids or ()))
    if key in cache:
        return cache[key]
    params = {"output": "extend", **spec["get"]}
    if hostids is not None:
        params[spec["owner"] + "s"] = hostids
    if ruleids is not None:
        params["discoveryids"] = ruleids
    rows = client.call(f"{spec['api']}.get", params)
    if spec["singleton"]:
        cache[key] = rows if isinstance(rows, dict) else (rows[0] if isinstance(rows, list) and rows else {})
        return cache[key]
    rows = rows or []

    def on(r) -> set[str]:
        return ({str(r[spec["owner"]])} if r.get(spec["owner"]) else set()) | \
            {str(h.get("hostid")) for h in r.get("hosts") or []}
    if hostids is not None:
        rows = [r for r in rows if on(r) & set(map(str, hostids))]
    if ruleids is not None:
        rows = [r for r in rows if str((r.get("discoveryRule") or {}).get("itemid")) in set(map(str, ruleids))]
    cache[key] = rows
    return rows


# --------------------------------------------------------------------------- planning

ENTRY_KEYS = {"name", "key", "username", "id", "params", "absent", "confirm", "host", "template", "rule", "share",
              "generate", "user", "secret"}


class Ctx:
    """What planning objects needs: config, server state, clients, the reference index and the guardrails."""

    def __init__(self, cfg: dict, conf: dict, st: dict, inv: dict, admin: bool):
        self.cfg, self.conf, self.st, self.inv, self.admin = cfg, conf, st, inv, admin
        self.root = Path(cfg.get("_root") or ".")
        self.ro: zbxlib.Client = st.get("_client")
        self.admin_c: zbxlib.Client | None = st.get("_admin") if admin else None
        z = zbxlib.settings(cfg)
        self.scope = zbxlib.Scope(z)
        self.match = zbxlib.match_hosts(z, inv, st.get("hosts") or [], hmlib.get(cfg, "site.domain") or "")
        aliases = {n: zh["host"] for n, zh in self.match.pairs.items()}
        if "_refs" not in st:
            st["_refs"] = RefIndex(self.admin_c or self.ro, aliases)
        self.index: RefIndex = st["_refs"]
        self.access = manage_access(cfg)
        if self.access and self.admin_c is not None and "self_user" not in st:
            # who runs apply: the lockout guardrails never let a plan change this user (GitHub issue #247)
            try:
                me = self.admin_c.call("user.checkAuthentication", {"token": self.admin_c.token})
                st["self_user"] = me if isinstance(me, dict) and me.get("userid") else None
            except zbxlib.ZabbixError:
                st["self_user"] = None
        self.self_user: dict | None = st.get("self_user")

    def reader(self, kind: str) -> zbxlib.Client:
        return self.admin_c if token_for(kind) == "admin" else (self.admin_c or self.ro)


def managed_host(ctx: Ctx, name: str) -> dict | None:
    """A managed Zabbix host by inventory name or Zabbix name."""
    zh = ctx.match.pairs.get(name) or next((z for z in ctx.match.pairs.values()
                                            if name in (z.get("host"), z.get("name"))), None)
    return zh if zh is not None and ctx.scope.host_managed(zh, True) else None


def managed_template(ctx: Ctx, name: str) -> dict | None:
    t = (ctx.st.get("templates") or {}).get(name)
    if t and any(ctx.scope.template_group(g["name"]) for g in t.get("templategroups") or []):
        return t
    return None


def plan_objects(plan, ctx: Ctx):
    """Every objects.<kind> (but objects.usergroup while manage_access is off: zbx_sync.plan_usergroups)."""
    objects = ctx.conf.get("objects") or {}
    if not isinstance(objects, dict):
        plan.errors.append("objects: a mapping of kind → entries")
        return
    unknown = [k for k in objects if k not in SPECS]
    for k in unknown:
        plan.errors.append(f"objects.{k}: not supported (kinds: {', '.join(sorted(SPECS))})")
    for o in plan.ops:              # groups, hosts and wrapper templates this plan creates first
        if o["action"] == "create" and o["method"] in ("hostgroup.create", "templategroup.create", "host.create",
                                                        "template.create"):
            kind = o["method"].split(".")[0]
            ctx.index.add_pending(kind, str(o["params"].get("name") or o["params"].get("host")))
    skipped, tokens = [], {}
    for kind in KIND_ORDER:
        if kind not in objects:
            continue
        spec = SPECS[kind]
        if kind == "usergroup" and not ctx.access:
            continue                                   # #224 settings only, in zbx_sync
        if spec["access"] and not ctx.access:
            plan.errors.append(f"objects.{kind}: users, roles, tokens and authentication are managed only with "
                               "zabbix.manage_access: true in homelab.yaml (the user's yes first); while it is off "
                               "they are read and reported (access.users)")
            continue
        if spec["token"] == "admin" and not ctx.admin:
            skipped.append(kind)
            continue
        if spec["access"] and ctx.self_user is None:
            plan.errors.append(f"objects.{kind}: the admin token's own user is unknown "
                               "(user.checkAuthentication failed), so access objects are not planned")
            continue
        tokens.setdefault(spec["token"], []).append(kind)
        try:
            if spec["singleton"]:
                plan_singleton(plan, ctx, kind, objects[kind])
            else:
                for e in objects[kind] or []:
                    plan_entry(plan, ctx, kind, e)
        except zbxlib.ZabbixError as e:
            plan.errors.append(f"objects.{kind}: the server refused the read ({e})")
    if skipped:
        plan.notes.append(f"objects {', '.join(skipped)}: skipped — they need the admin token: plan --admin "
                          "(zabbix-admin)")
    if tokens:
        plan.notes.append("tokens: " + "; ".join(f"{zbxlib.secret_name(ctx.cfg, t)} writes {', '.join(ks)}"
                                                 for t, ks in sorted(tokens.items())))
    if ctx.access and ctx.admin_c is not None and any(k in objects for k in ("user", "role", "usergroup")):
        # only with the admin token: without --admin no user or role change is planned (GitHub issue #293)
        check_super_admins(plan, ctx)


def entry_ident(spec: dict, e: dict) -> str | None:
    key = spec["conf"] or "name"
    v = e.get(key)
    if v is None and key != "name":
        v = e.get("name")
    return None if v is None else str(v)


def plan_entry(plan, ctx: Ctx, kind: str, e):
    spec = SPECS[kind]
    if not isinstance(e, dict):
        plan.errors.append(f"objects.{kind}: an entry is a mapping ({e!r})")
        return
    ident = entry_ident(spec, e)
    where = f"objects.{kind}.{ident}"
    bad = sorted(set(e) - ENTRY_KEYS)
    if not ident or bad:
        plan.errors.append(f"objects.{kind}: an entry needs {spec['conf'] or 'name'}" +
                           (f"; unknown key(s) {', '.join(bad)}" if bad else "") + f" ({e})")
        return
    params = e.get("params") or {}
    if not isinstance(params, dict):
        plan.errors.append(f"{where}: params is a mapping")
        return
    if spec["confirm"] and not e.get("confirm"):
        plan.errors.append(f"{where}: {kind} changes can lock users out: with the user's yes add `confirm: true` "
                           "to the entry")
        return
    # where the object lives (host, template, LLD rule, user)
    owner, owner_params, default_host, current = None, {}, None, None
    try:
        located = locate(plan, ctx, kind, e, where)
    except RefError as err:
        plan.errors.append(f"{where}: {err}")
        return
    if located is None:
        return
    owner, owner_params, default_host, rows = located
    label = f"{owner}/{ident}" if owner else ident
    matches = [r for r in rows if str(r.get(spec["name"])) == ident]
    if len(matches) > 1:
        plan.errors.append(f"{where}: {len(matches)} objects of that name on the server: left alone")
        return
    current = matches[0] if matches else None
    if spec["inherits"] and current is not None and str(current.get("templateid") or "0") not in ("0", ""):
        plan.errors.append(f"{where}: inherited from a template on {owner}: change it in the template (a wrapper "
                           "in wrappers:), not on the host")
        return
    if current is not None and str(current.get("flags") or "0") == "4":
        plan.errors.append(f"{where}: discovered by an LLD rule: change its prototype")
        return
    if e.get("absent"):
        if current is not None:
            guard_access(plan, ctx, kind, current, None, where, delete=True)
            plan.allow(kind, current[spec["idf"]])
            plan.add(kind, "delete", label, f"{spec['api']}.delete", [current[spec["idf"]]], [f"- {kind}"],
                     destructive=True, admin=spec["token"] == "admin", idkind=kind)
        return
    if kind == "drule":
        import zbx_sync
        why = zbx_sync.drule_ranges_ok(params, ctx.cfg)
        if why:
            plan.errors.append(f"{where}: {why}")
            return
    try:
        want = build_params(ctx, kind, e, params, default_host)
    except RefError as err:
        plan.errors.append(f"{where}: {err}")
        return
    template_key_note(plan, ctx, kind, e, ident, where)
    missing: list[str] = []
    resolved = resolve(want, ctx.index, missing)
    if missing:
        plan.errors.append(f"{where}: " + "; ".join(sorted(set(missing))))
        return
    admin = spec["token"] == "admin"
    destructive = spec["destructive"]
    ref = spec["ref"]
    if current is None:
        if kind == "token" and not e.get("secret"):
            plan.errors.append(f"{where}: a new token needs secret: (the secrets: entry whose keychain item gets "
                               "its value; never Git)")
            return
        guard_access(plan, ctx, kind, None, resolved, where)
        create = {spec["name"]: ident, **owner_params, **want}
        if kind == "map":
            create = map_params_for(create, None)
        if kind in ("item", "discoveryrule") and "interfaceid" not in create:
            iface = auto_interface(ctx, e, create)
            if iface:
                create["interfaceid"] = iface
        extra = {"idkind": kind}
        if ref:
            ctx.index.add_pending(ref, ident, e.get("host") or e.get("template"))
            extra["ref"] = [ref, ident, e.get("host") or e.get("template")]
        if kind == "token":
            extra["secret_to"] = str(e["secret"])
            secret_entry_ok(plan, ctx, where, str(e["secret"]))
        plan.add(kind, "create", label, f"{spec['api']}.create", create,
                 [f"+ {kind}" + (f" on {owner}" if owner else "") + create_note(kind, e)],
                 destructive=destructive, admin=admin, **extra)
        return
    have = server_view(kind, current)
    if kind == "map":
        resolved = map_positions(resolved)
    unordered = spec["unordered"]
    import zbx_sync
    if zbx_sync._subset(resolved, have, unordered):
        return
    guard_access(plan, ctx, kind, current, resolved, where)
    diff = [k for k, v in resolved.items() if not zbx_sync._subset(v, have.get(k), unordered, (k,))]
    upd = dict(want)
    if kind == "map":
        upd = map_params_for(upd, current)
    plan.allow(kind, current[spec["idf"]])
    plan.add(kind, "update", label, f"{spec['api']}.update", {spec["idf"]: current[spec["idf"]], **upd},
             [f"~ {kind}: {', '.join(diff)}"], destructive=destructive, admin=admin, idkind=kind)


def create_note(kind: str, e: dict) -> str:
    if kind == "token":
        return f" for {e.get('user')} (its value goes to the keychain item of secret {e.get('secret')}, never Git)"
    if kind == "script":
        return " (runs commands on hosts)"
    return ""


def secret_entry_ok(plan, ctx: Ctx, where: str, name: str):
    entry = hmlib.get(ctx.cfg, f"secrets.{name}")
    if not isinstance(entry, dict) or not entry.get("service"):
        plan.errors.append(f"{where}: secret {name!r} is not defined under secrets: in homelab.yaml (kind env, a "
                           "keychain service): the new token's value is stored there")


def locate(plan, ctx: Ctx, kind: str, e: dict, where: str):
    """(owner label, owner params for a create, default host for references, the server's objects there) or None
    after an error."""
    spec = SPECS[kind]
    scope = spec["scope"]
    reader = ctx.reader(kind)
    if scope is None:
        return None, {}, None, read_objects(ctx.st, kind, reader)
    if scope == "user":
        user = e.get("user")
        if not user:
            plan.errors.append(f"{where}: a token needs user: (whose token it is)")
            return None
        uid = ctx.index.lookup("user", str(user))
        if uid is None:
            plan.errors.append(f"{where}: no user {user!r}")
            return None
        rows = [r for r in read_objects(ctx.st, kind, reader) if str(r.get("userid")) == uid]
        return str(user), {"userid": uid}, None, rows
    if scope in ("template", "hosttemplate") and e.get("template"):
        t = managed_template(ctx, str(e["template"]))
        if t is None:
            plan.errors.append(f"{where}: template {e['template']!r} isn't in managed_scope.template_groups")
            return None
        tid = str(t["templateid"])
        plan.allow("host", tid)
        key = "templateid" if kind == "templatedashboard" else "hostid"
        return str(e["template"]), {key: tid}, str(e["template"]), read_objects(ctx.st, kind, reader,
                                                                                 hostids=[tid])
    if scope == "template":
        plan.errors.append(f"{where}: needs template: (a template in managed_scope.template_groups)")
        return None
    host = e.get("host")
    if not host:
        plan.errors.append(f"{where}: needs host: (a managed host)" + (" or template:" if scope == "hosttemplate"
                                                                         else ""))
        return None
    zh = managed_host(ctx, str(host))
    if zh is None:
        plan.errors.append(f"{where}: host {host!r} isn't a managed Zabbix host (matched to the inventory, in "
                           "managed_scope)")
        return None
    hid = str(zh["hostid"])
    plan.allow("host", hid)
    if scope == "rule":
        rule = e.get("rule")
        if not rule:
            plan.errors.append(f"{where}: needs rule: (the key of the LLD rule on {host})")
            return None
        rid = ctx.index.lookup("lld", str(rule), zh["host"])
        if rid is None:
            if ("lld", str(rule), zh["host"]) in ctx.index.pending:
                return str(host), {"ruleid": {"$ref": "lld", "name": str(rule), "host": zh["host"]}}, zh["host"], []
            plan.errors.append(f"{where}: no LLD rule {rule!r} on {host}")
            return None
        params = {"ruleid": rid}
        return f"{host}/{rule}", params, zh["host"], read_objects(ctx.st, kind, reader, ruleids=[rid])
    params = {"hostid": hid} if kind not in ("trigger",) else {}
    return str(host), params, zh["host"], read_objects(ctx.st, kind, reader, hostids=[hid])


def build_params(ctx: Ctx, kind: str, e: dict, params: dict, default_host: str | None) -> dict:
    """The entry's params as plan values (references marked), with the per-kind conveniences."""
    params = dict(params)
    if kind in ("dashboard", "templatedashboard"):
        if e.get("generate"):
            if e["generate"] != "site_overview" or kind != "dashboard":
                raise RefError("generate: only site_overview (on a dashboard)")
            params.setdefault("pages", site_overview(ctx.cfg))
            params.setdefault("display_period", 30)
        if "pages" in params:
            params["pages"] = encode_pages(params["pages"], default_host)
    elif e.get("generate"):
        raise RefError("generate: only on a dashboard")
    if e.get("share") is not None:
        if not SPECS[kind]["share"]:
            raise RefError(f"share: only on {', '.join(k for k, s in SPECS.items() if s['share'])}")
        params.update(share_params(e["share"], kind))
    if kind == "trigger" and e.get("host") and "expression" not in params:
        raise RefError("a trigger needs params.expression")
    if kind == "usergroup":
        # the words objects.usergroup took before manage_access (GitHub issue #224)
        names = {"default": "0", "internal": "1", "ldap": "2", "disabled": "3"}
        if str(params.get("gui_access", "")).lower() in names:
            params["gui_access"] = names[str(params["gui_access"]).lower()]
        if isinstance(params.get("mfa_status"), bool) or str(params.get("mfa_status", "")).lower() in (
                "true", "false", "yes", "no", "enabled", "disabled", "on", "off"):
            params["mfa_status"] = "1" if str(params["mfa_status"]).lower() in ("true", "yes", "enabled", "on") \
                else "0"
        if "mfa" in params:
            mfa = params.pop("mfa")
            params["mfaid"] = "0" if str(mfa).lower() == "default" else {"mfa": str(mfa)}
    out = {k: (v if k == "pages" else encode(v, ctx.root, default_host)) for k, v in params.items()}
    return out


def server_view(kind: str, obj: dict) -> dict:
    if kind == "map":
        return map_positions(obj)
    return obj


def auto_interface(ctx: Ctx, e: dict, params: dict) -> str | None:
    """The host's main interface of the item type's kind (agent, SNMP, IPMI, JMX), for a new item that names
    none."""
    want = {"0": "1", "20": "2", "12": "3", "16": "4"}.get(str(params.get("type", "")))
    zh = managed_host(ctx, str(e.get("host") or ""))
    if not want or zh is None:
        return None
    for i in zh.get("interfaces") or []:
        if str(i.get("type")) == want and str(i.get("main", "1")) == "1":
            return str(i.get("interfaceid"))
    return None


def template_key_note(plan, ctx: Ctx, kind: str, e: dict, ident: str, where: str):
    """Warn when a template config.yaml links to the host defines the same key (the item would be in two
    places; Zabbix refuses the link or the create)."""
    if kind not in ("item", "discoveryrule") or not e.get("host"):
        return
    host_conf = (ctx.conf.get("hosts") or {}).get(str(e["host"])) or {}
    names = list(host_conf.get("templates") or [])
    ids = [str(ctx.st["templates"][t]["templateid"]) for t in names if t in (ctx.st.get("templates") or {})]
    if not ids:
        return
    rows = read_objects(ctx.st, kind, ctx.admin_c or ctx.ro, hostids=ids)
    hit = [r for r in rows if str(r.get("key_")) == ident]
    if hit:
        tnames = {str(ctx.st["templates"][t]["templateid"]): t for t in names if t in ctx.st["templates"]}
        plan.notes.append(f"{where}: template {tnames.get(str(hit[0].get('hostid')), 'a linked template')} also "
                          "defines this key: keep it in one place (the template's wrapper, or here)")


def plan_singleton(plan, ctx: Ctx, kind: str, entry):
    spec = SPECS[kind]
    where = f"objects.{kind}"
    if not isinstance(entry, dict) or set(entry) - {"params", "confirm"}:
        plan.errors.append(f"{where}: one mapping {{params: {{…}}}}" + (", confirm: true" if spec["confirm"] else ""))
        return
    params = entry.get("params") or {}
    if spec["confirm"] and params and not entry.get("confirm"):
        plan.errors.append(f"{where}: changes here can lock every user out: with the user's yes add "
                           "`confirm: true`")
        return
    try:
        want = {k: encode(v, ctx.root) for k, v in params.items()}
    except RefError as err:
        plan.errors.append(f"{where}: {err}")
        return
    missing: list[str] = []
    resolved = resolve(want, ctx.index, missing)
    if missing:
        plan.errors.append(f"{where}: " + "; ".join(sorted(set(missing))))
        return
    cur = read_objects(ctx.st, kind, ctx.reader(kind))
    import zbx_sync
    if zbx_sync._subset(resolved, cur, spec["unordered"]):
        return
    diff = [k for k, v in resolved.items() if not zbx_sync._subset(v, cur.get(k), spec["unordered"], (k,))]
    plan.add(kind, "update", kind, f"{spec['api']}.update", want, [f"~ {kind}: {', '.join(diff)}"],
             destructive=spec["destructive"], admin=spec["token"] == "admin")


# --------------------------------------------------------------------------- access guardrails (phase 6)

def guard_access(plan, ctx: Ctx, kind: str, current: dict | None, want: dict | None, where: str,
                 delete: bool = False):
    """Lockout guardrails: the user whose token runs apply is never changed or deleted (nor its role, its tokens,
    or its membership in a group it is in); `check_super_admins` keeps at least one Super admin."""
    me = ctx.self_user or {}
    uid, roleid = str(me.get("userid") or ""), str(me.get("roleid") or "")
    if not SPECS[kind]["access"] or not uid:
        return
    if kind == "user" and current is not None and str(current.get("userid")) == uid:
        plan.errors.append(f"{where}: this is the user whose token runs apply ({me.get('username')}): never "
                           "changed or deleted here")
    elif kind == "role" and current is not None and str(current.get("roleid")) == roleid:
        plan.errors.append(f"{where}: the role of the user whose token runs apply: never changed or deleted here")
    elif kind == "token" and current is not None and str(current.get("userid")) == uid:
        plan.errors.append(f"{where}: a token of the user whose token runs apply: never changed or deleted here")
    elif kind == "usergroup" and current is not None:
        members = {str(u.get("userid")) for u in current.get("users") or []}
        if uid in members:
            if delete:
                plan.errors.append(f"{where}: the user whose token runs apply is a member: never deleted here")
            elif want is not None and "users" in want and uid not in {str(u.get("userid")) for u in want["users"]
                                                                       if isinstance(u, dict)}:
                plan.errors.append(f"{where}: would remove the user whose token runs apply from the group")
            elif want is not None and str(want.get("users_status", "0")) == "1":
                plan.errors.append(f"{where}: would disable the user whose token runs apply")


def check_super_admins(plan, ctx: Ctx):
    """After the planned user and role changes, at least one enabled Super admin must be left. Without the admin
    token nothing to check: users and roles are read and changed with it only (GitHub issue #293)."""
    if ctx.admin_c is None:
        return
    try:
        users = read_objects(ctx.st, "user", ctx.admin_c)
        roles = {str(r["roleid"]): str(r.get("type")) for r in read_objects(ctx.st, "role", ctx.admin_c)}
    except zbxlib.ZabbixError:
        return
    role_type = dict(roles)
    user_role = {str(u["userid"]): str(u.get("roleid")) for u in users}
    for o in plan.ops:
        p = o["params"]
        if o["kind"] == "role" and o["action"] == "update" and "type" in p:
            role_type[str(p["roleid"])] = str(p["type"])
        elif o["kind"] == "role" and o["action"] == "delete":
            for rid in p:
                role_type[str(rid)] = "deleted"
        elif o["kind"] == "user" and o["action"] == "update" and "roleid" in p:
            rid = p["roleid"]
            user_role[str(p["userid"])] = str(rid) if not isinstance(rid, dict) else \
                str(ctx.index.lookup("role", rid.get("name")) or "")
        elif o["kind"] == "user" and o["action"] == "delete":
            for i in p:
                user_role.pop(str(i), None)
    if not any(role_type.get(r) == "3" for r in user_role.values()):
        plan.errors.append("access: the plan would leave no Super admin: refused")


# --------------------------------------------------------------------------- apply hooks

def after_create(op: dict, result, client: zbxlib.Client, cfg: dict, index: RefIndex | None):
    """What a create needs right after it: remember the new id for later references; a new API token is
    generated and its value goes straight to the keychain (never printed, never in a file)."""
    spec = SPECS.get(op.get("idkind") or "")
    if spec is None:
        return
    ids = (result or {}).get(spec["result"]) or []
    if op.get("ref") and ids and index is not None:
        kind, name, host = op["ref"]
        index.created(kind, name, ids[0], host)
    if op.get("idkind") == "token" and ids:
        gen = client.call("token.generate", [ids[0]]) or []
        value = (gen[0] or {}).get("token") if gen else None
        if not value:
            raise zbxlib.ZabbixError(f"token {op['target']}: created but no value came back: generate it in the UI")
        store_keychain(cfg, op["secret_to"], value)


def store_keychain(cfg: dict, name: str, value: str):
    """Write a secret's value to its keychain item through `security -i` on stdin (never argv or a file)."""
    import os
    entry = hmlib.secret_entry(cfg, name)
    account = entry.get("account") or os.environ.get("USER", "")
    q = lambda t: '"' + t.replace("\\", "\\\\").replace('"', '\\"') + '"'   # noqa: E731
    cmd = f"add-generic-password -U -T /usr/bin/security -a {q(account)} -s {q(entry['service'])} -w {q(value)}\n"
    r = subprocess.run(["/usr/bin/security", "-i"], input=cmd, text=True, capture_output=True, timeout=30)
    if r.returncode != 0:
        raise zbxlib.ZabbixError(f"the new token's value could not be stored in keychain item {entry['service']} "
                                 "(locked keychain?): delete the token in Zabbix and apply again")


def verify(done: list[tuple[dict, object]], client: zbxlib.Client, index: RefIndex) -> list[str]:
    """After apply, for dashboards: every widget field that references an object must be on the server as planned
    (Zabbix drops a field that points at an object the owner can't see or that doesn't exist). `done` holds each
    applied op with its result."""
    problems = []
    for o, result in done:
        spec = SPECS.get(o.get("idkind") or "")
        if not spec or not spec["verify"] or o["action"] == "delete":
            continue
        ident = o["params"].get(spec["idf"]) or ((result or {}).get(spec["result"]) or [None])[0]
        rows = client.call(f"{spec['api']}.get", {"output": "extend", f"{spec['idf']}s": [ident], **spec["get"]}) or []
        cur = next((r for r in rows if str(r.get(spec["idf"])) == str(ident)), None)
        if cur is None:
            problems.append(f"{o['kind']} {o['target']}: not found after apply")
            continue
        missing: list[str] = []
        pages = resolve(o["params"].get("pages") or [], index, missing)
        for i, page in enumerate(pages):
            have_page = (cur.get("pages") or [])[i] if i < len(cur.get("pages") or []) else {}
            for w in page.get("widgets") or []:
                hw = next((h for h in have_page.get("widgets") or []
                           if str(h.get("type")) == str(w.get("type")) and str(h.get("x", "0")) == str(w.get("x", 0))
                           and str(h.get("y", "0")) == str(w.get("y", 0))), None)
                have = {str(f.get("name")): str(f.get("value")) for f in (hw or {}).get("fields") or []}
                for f in w.get("fields") or []:
                    if str(f.get("type")) in FIELD_KINDS and have.get(str(f["name"])) != str(f.get("value")):
                        problems.append(f"{o['kind']} {o['target']}: page {page.get('name') or i + 1}, widget "
                                        f"{w.get('name') or w.get('type')}: field {f['name']} "
                                        f"({FIELD_KINDS[str(f['type'])]} reference) is not on the server")
    return problems


# --------------------------------------------------------------------------- export (bootstrap)

def _strip(obj, readonly: frozenset, idf: str | None, path: tuple = ()):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            p = ".".join(path + (k,))
            if (not path and (k == idf or k in readonly or k in _COMMON_RO)) or p in readonly:
                continue
            out[k] = _strip(v, readonly, idf, path + (k,))
        return out
    if isinstance(obj, list):
        return [_strip(x, readonly, idf, path + ("*",)) for x in obj]
    return obj


def _reverse(obj, reverse: dict, index: RefIndex, path: tuple = ()):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            p = path + (k,)
            kind = reverse.get(p)
            if kind and not isinstance(v, (dict, list)) and str(v) not in ("", "0"):
                got = index.describe(kind, str(v))
                out[k] = ({kind: got[0], **({"host": got[1]} if got[1] else {})} if got else v)
            else:
                out[k] = _reverse(v, reverse, index, p)
        return out
    if isinstance(obj, list):
        return [_reverse(x, reverse, index, path + ("*",)) for x in obj]
    return obj


def export_entry(kind: str, obj: dict, index: RefIndex, owner: dict | None = None) -> dict:
    """A server object as a config.yaml entry (ids back to names; read-only fields out), so that planning it shows
    no change."""
    spec = SPECS[kind]
    if kind == "map":
        obj = map_positions(obj)
    params = _strip(obj, spec["readonly"], spec["idf"])
    params = _reverse(params, spec["reverse"], index)
    if kind in ("dashboard", "templatedashboard"):
        for page in params.get("pages") or []:
            for w in page.get("widgets") or []:
                w["fields"] = fields_mapping(w.get("fields") or [], index)
    ident = params.pop(spec["name"], None) if not spec["singleton"] else None
    if spec["singleton"]:
        return {"params": params}
    entry = {spec["conf"] or "name": ident, **(owner or {})}
    if kind == "token":
        params.pop("name", None)
    entry["params"] = params
    return entry


def export_kind(kind: str, st: dict, client: zbxlib.Client, cfg: dict, inv: dict) -> list[dict] | dict:
    """objects.<kind> as config.yaml entries, from what the server has now (managed hosts and templates only for
    host- and template-level kinds; never a secret)."""
    spec = SPECS[kind]
    index = st.get("_refs") or RefIndex(client)
    st["_refs"] = index
    if spec["singleton"]:
        return export_entry(kind, read_objects(st, kind, client), index)
    if spec["scope"] is None:
        return [export_entry(kind, o, index) for o in read_objects(st, kind, client)]
    if spec["scope"] == "user":
        out = []
        for o in read_objects(st, kind, client):
            user = index.name_of("user", str(o.get("userid")))
            out.append(export_entry(kind, o, index, {"user": user}))
        return out
    z = zbxlib.settings(cfg)
    scope = zbxlib.Scope(z)
    out = []
    if spec["scope"] in ("template", "hosttemplate"):
        for name, t in sorted((st.get("templates") or {}).items()):
            if any(scope.template_group(g["name"]) for g in t.get("templategroups") or []):
                for o in read_objects(st, kind, client, hostids=[str(t["templateid"])]):
                    out.append(export_entry(kind, o, index, {"template": name}))
    if spec["scope"] in ("host", "hosttemplate", "rule"):
        m = zbxlib.match_hosts(z, inv, st.get("hosts") or [], hmlib.get(cfg, "site.domain") or "")
        for name, zh in sorted(m.pairs.items()):
            if not scope.host_managed(zh, True):
                continue
            hid = str(zh["hostid"])
            if spec["scope"] == "rule":
                for rule in read_objects(st, "discoveryrule", client, hostids=[hid]):
                    if str(rule.get("templateid") or "0") != "0":
                        continue
                    for o in read_objects(st, kind, client, ruleids=[str(rule["itemid"])]):
                        if str(o.get("templateid") or "0") == "0":
                            out.append(export_entry(kind, o, index, {"host": name, "rule": rule["key_"]}))
                continue
            for o in read_objects(st, kind, client, hostids=[hid]):
                if str(o.get("templateid") or "0") == "0" and str(o.get("flags") or "0") == "0":
                    out.append(export_entry(kind, o, index, {"host": name}))
    return out


def parse_kinds(text: str) -> list[str]:
    kinds = [k.strip() for k in re.split(r"[,\s]+", text or "") if k.strip()]
    if kinds == ["all"]:
        return [k for k in KIND_ORDER]
    bad = [k for k in kinds if k not in SPECS]
    if bad:
        raise hmlib.ConfigError(f"unknown object kind(s) {', '.join(bad)} (kinds: {', '.join(sorted(SPECS))}, all)")
    return kinds


# secret values never leave Zabbix through an export: these fields are left out (keys left out are left alone by a
# plan); the user adds them back as {secret: <name>}
SECRET_FIELDS = {"passwd", "password", "token", "tls_psk", "tls_psk_identity", "bind_password", "client_secret",
                 "authpassphrase", "privpassphrase", "community", "ssl_key_password", "privatekey", "passphrase",
                 "secret", "api_token", "smtp_password"}


def scrub(node, removed: set, path: str = ""):
    """Secret fields out of exported entries (and the value of secret macros); `removed` collects their paths."""
    if isinstance(node, dict):
        out = {}
        secret_macro = "macro" in node and str(node.get("type")) == "1"
        for k, v in node.items():
            p = f"{path}.{k}" if path else str(k)
            if (str(k).lower() in SECRET_FIELDS and not isinstance(v, (dict, list)) and v not in ("", None)) or \
                    (secret_macro and k == "value"):
                removed.add(re.sub(r"\.\d+(?=\.|$)", "", p).lstrip("."))
                continue
            out[k] = scrub(v, removed, p)
        return out
    if isinstance(node, list):
        return [scrub(x, removed, f"{path}.{i}") for i, x in enumerate(node)]
    return node


def gather(cfg: dict, kinds: list[str], admin: bool) -> tuple[dict, list[str]]:
    """objects.<kind> entries for the kinds, from the server (read-only: the ro token, and the admin token's client
    opened read-only for Super admin kinds), with secrets left out. Returns (entries by kind, notes)."""
    import zabbix_api
    import zbx_sync
    root = Path(cfg["_root"])
    c = zbxlib.connect(cfg, "ro")
    admin_c = None
    if admin:
        admin_c = zbxlib.connect(cfg, "admin")
        admin_c.role = "ro"                     # exporting only reads, whatever the token could do
    st = zbx_sync.read_state(c, admin_c)
    st["_refs"] = RefIndex(admin_c or c)
    inv = zabbix_api.inventory(root, cfg)
    out, notes = {}, []
    for kind in kinds:
        spec = SPECS[kind]
        if spec["token"] == "admin" and admin_c is None:
            notes.append(f"{kind}: needs --admin (zabbix-admin token, read-only here)")
            continue
        try:
            entries = export_kind(kind, st, admin_c if spec["token"] == "admin" else (admin_c or c), cfg, inv)
        except zbxlib.ZabbixError as e:
            notes.append(f"{kind}: not readable ({e})")
            continue
        if kind == "image":                   # the pictures themselves stay out (built-in icons are large)
            for e in entries:
                e["params"].pop("image", None)
        removed: set = set()
        entries = scrub(entries, removed)
        if removed:
            notes.append(f"{kind}: secret field(s) left out ({', '.join(sorted(removed))}): add them as "
                         "{secret: <name>} where they should be managed")
        if entries:
            out[kind] = entries
    return out, notes


def export_objects(a, cfg: dict) -> int:
    """zabbix_api.py export --objects KINDS | --all [--admin]: objects.<kind> in config.yaml form →
    zabbix/export/objects/<kind>.yaml, for review and for copying into zabbix/config.yaml."""
    import zbx_sync
    kinds = parse_kinds(a.objects or "all")
    data, notes = gather(cfg, kinds, bool(getattr(a, "admin", False)))
    root = Path(cfg["_root"])
    out = root / "zabbix" / "export" / "objects"
    for kind, entries in data.items():
        n = 1 if isinstance(entries, dict) else len(entries)
        if a.no_write:
            print(f"  objects.{kind}: {n} object(s)")
            continue
        out.mkdir(parents=True, exist_ok=True)
        hmlib.atomic_write(out / f"{kind}.yaml", f"# zabbix_api.py export --objects {kind}: objects.{kind} as "
                           "zabbix/config.yaml takes it (secret values left out). Copy what you want managed.\n"
                           + zbx_sync.json_to_yaml({kind: entries}))
        print(f"  objects.{kind}: {n} object(s) → {(out / (kind + '.yaml')).relative_to(root)}")
    for n in notes:
        print(f"  note: {n}")
    return 0
