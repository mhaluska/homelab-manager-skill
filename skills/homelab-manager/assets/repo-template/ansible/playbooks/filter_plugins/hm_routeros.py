"""Filters for the RouterOS playbooks (homelab-manager, GitHub issue #259).

The playbooks read a device's state with one RouterOS script whose output is one value per line, `<kind>|<name>|…`,
so no line is longer than the terminal (network_cli cuts lines at 80 columns) and a list value (service ranges,
group policies) is one line per item. hm_ros_state turns those lines into a dict; the parsing lives here, not in
Jinja, so it is unit-tested on RouterOS 7.21 and 7.24 output (tests/test_routeros.py).

Lines (unknown kinds and echoed command lines are ignored):
  ver|<version>                              /system resource version
  svc|<service>|disabled|<true|false>         /ip service, read from its property map
  svc|<service>|port|<port>
  svc|<service>|certificate|<name>
  addr|<service>|<range>                      one per range: `address` (up to 7.23) and `available-from` (7.24 on)
  user|<name>|<group>
  group|<name>                                every group, also one without policies
  pol|<group>|<policy>                        one per policy; `!policy` (not granted) is left out
  cert|<name>
  me|<user>|<address>                         active SSH sessions
  mac|<list> · macwinbox|<list> · disc|<list> MAC server, MAC Winbox, neighbour discovery interface lists
  list|<name>|<members>                       interface lists and how many members each has

hm_ros_quote puts a user-supplied value (a certificate, group, user or interface list name) into a RouterOS command
as one quoted, escaped string (GitHub issue #258).

Plain Python, no Ansible import, so the tests load it directly.
"""
from __future__ import annotations

import ipaddress
import re


def _nets(values) -> list[str]:
    """Ranges as sorted, unique, canonical CIDRs (`192.0.2.5` and `192.0.2.5/32` are one); kept as given when not an
    address."""
    out = set()
    for v in values or []:
        for part in re.split(r"[,;\s]+", str(v)):
            if not part:
                continue
            try:
                out.add(str(ipaddress.ip_network(part, strict=False)))
            except ValueError:
                out.add(part)
    return sorted(out)


def hm_ros_nets(values) -> list[str]:
    """A list of CIDRs (or one comma-separated string) in the form hm_ros_state gives service ranges."""
    return _nets([values] if isinstance(values, str) else values)


def hm_ros_state(lines) -> dict:
    """The state lines of a RouterOS state script (a list, or one string) as a dict:
    {version, services: {name: {enabled, port, certificate, ranges}}, users: {name: group},
     groups: {name: [policies]}, certs: [names], sessions: [[user, address]], mac, macwinbox, disc,
     lists: {name: members}}. Missing parts are empty."""
    if isinstance(lines, str):
        lines = lines.splitlines()
    st: dict = {"version": "", "services": {}, "users": {}, "groups": {}, "certs": [], "sessions": [],
                "mac": None, "macwinbox": None, "disc": None, "lists": {}}
    ranges: dict[str, list[str]] = {}
    for raw in lines or []:
        line = str(raw).replace("\r", "").strip()
        kind, sep, rest = line.partition("|")
        if not sep:
            continue
        if kind == "ver":
            st["version"] = rest
        elif kind == "svc":
            name, _, rest = rest.partition("|")
            field, _, value = rest.partition("|")
            svc = st["services"].setdefault(name, {"enabled": False, "port": "", "certificate": "", "ranges": []})
            if field == "disabled":
                svc["enabled"] = value.lower() in ("false", "no")
            elif field in ("port", "certificate"):
                svc[field] = "" if value == "none" and field == "certificate" else value
        elif kind == "addr":
            name, _, value = rest.partition("|")
            ranges.setdefault(name, []).append(value)
        elif kind == "user":
            name, _, group = rest.partition("|")
            st["users"][name] = group
        elif kind == "group":
            st["groups"].setdefault(rest, [])
        elif kind == "pol":
            name, _, value = rest.partition("|")
            pols = st["groups"].setdefault(name, [])
            for p in re.split(r"[,;]", value):
                if p and not p.startswith("!") and p not in pols:
                    pols.append(p)
        elif kind == "cert":
            if rest not in st["certs"]:
                st["certs"].append(rest)
        elif kind == "me":
            user, _, addr = rest.partition("|")
            if [user, addr] not in st["sessions"]:
                st["sessions"].append([user, addr])
        elif kind in ("mac", "macwinbox", "disc"):
            st[kind] = rest
        elif kind == "list":
            name, _, members = rest.partition("|")
            st["lists"][name] = int(members) if members.isdigit() else 0
    for name, values in ranges.items():
        st["services"].setdefault(name, {"enabled": False, "port": "", "certificate": "", "ranges": []})
        st["services"][name]["ranges"] = _nets(values)
    for name in st["groups"]:
        st["groups"][name] = sorted(st["groups"][name])
    return st


def hm_ros_me(state: dict, user: str) -> list[str]:
    """The addresses the device sees this Ansible user's SSH sessions come from (`user+ct…` login options dropped)."""
    user = re.sub(r"\+.*$", "", str(user or ""))
    out = []
    for u, addr in (state or {}).get("sessions") or []:
        if u == user and addr not in out:
            out.append(addr)
    return out


def hm_ros_outside(addresses, ranges) -> list[str]:
    """The addresses that are in none of the ranges (an address that is not an IPv4/IPv6 address counts as outside)."""
    nets = []
    for r in ranges or []:
        try:
            nets.append(ipaddress.ip_network(str(r), strict=False))
        except ValueError:
            pass
    out = []
    for a in addresses or []:
        try:
            ip = ipaddress.ip_address(str(a))
        except ValueError:
            out.append(a)
            continue
        if not any(ip.version == n.version and ip in n for n in nets):
            out.append(a)
    return out


def hm_ros_quote(value) -> str:
    """A value as one quoted RouterOS console string (GitHub issue #258): `\\`, `"`, `$` and `?` escaped, so a name with
    spaces stays one argument and nothing in it is read as a variable or the help key. Control characters are
    refused: they would end or change the command."""
    s = str(value)
    if re.search(r"[\x00-\x1f\x7f]", s):
        raise ValueError(f"{s!r}: a RouterOS value can't hold control characters")
    return '"' + re.sub(r'([\\"$?])', r"\\\1", s) + '"'


class FilterModule:
    def filters(self):
        return {"hm_ros_state": hm_ros_state, "hm_ros_nets": hm_ros_nets, "hm_ros_me": hm_ros_me,
                "hm_ros_outside": hm_ros_outside, "hm_ros_quote": hm_ros_quote}
