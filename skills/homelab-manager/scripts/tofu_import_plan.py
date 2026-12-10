#!/usr/bin/env python3
"""OpenTofu `import {}` blocks and tfvars entries for Proxmox guests OpenTofu doesn't manage yet (GitHub issue #149).

    tofu_import_plan.py [--site NAME] [--guest NAME|VMID ...] [--write]

Reads the site's discovery/proxmox.json (proxmox_inventory.py --details, 0.61.0 or later) and its environment's
homelab.auto.tfvars (tofu/environments/<env>). For each guest that has no entry there yet it prints an import block
and a `vms` / `containers` entry for the template's modules, with what Proxmox has now: node, cores, memory, swap,
disks (size, datastore, extra_disks), bridge, VLAN tag, MAC address, static address and gateway, DNS (LXC), tags,
cpu_type, on_boot, protection, description, started, unprivileged and nesting, and what an older guest has that a
cloned one doesn't (0.62.0: sockets, NUMA, CPU flags, ballooning, disk cache/ssd/iothread/discard/backup, start
order, OS type, machine, no cloud-init drive or serial port, a CD-ROM, NIC firewall/MTU/queues, LXC features, mount
points and console; 0.63.0: further NICs as extra_nics; 0.64.0: UEFI firmware, EFI disk and TPM state, PCI
devices passed through by resource mapping; 0.85.0: an LXC's devices, devN). An attribute is left out where
Proxmox's value equals the environment's default for it: its variables.tf optional() default, else the template's.
Above an entry a comment names what the first plan will still change (the few settings the modules don't carry,
e.g. disk I/O limits). A guest the modules can't represent without a
rebuild or lost hardware (a raw PCI ID or USB passthrough, a root disk other than scsi0, NICs or mount points
numbered with a gap, VLAN trunks, ...) gets no entry: it stays unmanaged, with a line for docs/decisions.md.
A Windows VM gets ansible_groups = ["windows"]; a guest without Proxmox tags that discovery knows (its inventory
host's OS and container runtime) a comment line with suggested tags, never set. An Ansible host whose
ansible_host differs from what the ansible_hosts output would compute keeps it (ansible_host in the entry).

Read-only by default (stdout). --write creates or extends imports.tf in the environment and adds the entries inside
the `vms` / `containers` maps of homelab.auto.tfvars; it never changes an existing entry or import block. Then the
normal loop: tofu plan, review (1 to import per guest, no replace), the user's yes, apply, remove the import blocks.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hmlib  # noqa: E402
from guest_map import inventory_index, inventory_match  # noqa: E402

CONFIG_VERSION = 3          # proxmox_inventory.CONFIG_VERSION that carries cpu, protection, swap, DNS, hostname (2)
#                             and an LXC's console settings (3)
LXC_OS_TYPES = {"alpine", "archlinux", "centos", "debian", "devuan", "fedora", "gentoo", "nixos", "opensuse",
                "ubuntu", "unmanaged"}   # bpg operating_system.type
VM_OS_TYPES = {"l24", "l26", "other", "solaris", "w2k", "w2k3", "w2k8", "win7", "win8", "win10", "win11", "wvista",
               "wxp"}
DISK_FIELDS = ("discard", "iothread", "ssd", "cache", "backup")   # extra_disks fields of 0.62.0 (with disk_cache)
KEY_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$")   # a map key the modules use as name
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
VM_NIC_MODELS = {"virtio", "e1000", "e1000e", "rtl8139", "vmxnet3"}   # bpg network_device.model
VM_EXTRA_RE =re.compile(r"^(scsi([1-9]|[12][0-9]|30)|virtio([0-9]|1[0-5])|sata[0-5])$")
DISK_RE = re.compile(r"^(scsi|virtio|sata|ide)\d+$")
SAME_AGAIN = "the provider's default, read as unset on import, so the first plan sets it again (nothing changes)"
NO_TEMPLATE_FILE ="local:vztmpl/imported.tar.zst"   # placeholder: ignored after creation


# --- HCL text (tfvars, variables.tf) ---------------------------------------------------------------------------

def mask(text: str) -> str:
    """text with string contents and comments blanked (same length, newlines kept), so braces and `=` found in the
    result are structure."""
    out, i, n = list(text), 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] not in '"\n':
                j += 2 if text[j] == "\\" else 1
            for k in range(i + 1, min(j, n)):
                out[k] = "_"
            i = j + 1
        elif c == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        else:
            i += 1
    return "".join(out)


def closing(masked: str, open_at: int) -> int:
    """Index of the bracket closing the one at open_at (-1 if unbalanced)."""
    depth = 0
    for i in range(open_at, len(masked)):
        if masked[i] in "{[(":
            depth += 1
        elif masked[i] in "}])":
            depth -= 1
            if depth == 0:
                return i
    return -1


ASSIGN_RE = re.compile(r'("[^"\n]*"|[A-Za-z_][\w-]*)[ \t]*=(?!=)[ \t]*')


def assignments(text: str, masked: str, start: int, end: int) -> list[tuple[str, int, int]]:
    """[(name, value start, value end)] of the attributes directly inside text[start:end]: a {…} or […] value runs
    to its closing bracket (included), any other to the end of its line (a trailing comment left out)."""
    out, depth, i, line_start = [], 0, start, True
    while i < end:
        c = masked[i]
        if c == "\n":
            line_start = True
        elif c not in " \t\r":
            m = ASSIGN_RE.match(masked, i, end) if line_start and depth == 0 else None
            line_start = False
            if m:
                v = e = m.end()
                inner = 0     # the value ends at a newline outside its brackets, or at the enclosing block's bracket
                while e < end and not (masked[e] == "\n" and inner == 0):
                    if masked[e] in "{[(":
                        inner += 1
                    elif masked[e] in "}])":
                        if inner == 0:
                            break
                        inner -= 1
                    e += 1
                e = v + len(masked[v:e].rstrip())
                out.append((text[m.start(1):m.end(1)].strip('"'), v, e))
                i = e
                continue
            if c in "{[(":
                depth += 1
            elif c in "}])":
                depth -= 1
        i += 1
    return out


def top(text: str) -> tuple[str, dict[str, tuple[int, int]]]:
    masked = mask(text)
    return masked, {k: (s, e) for k, s, e in assignments(text, masked, 0, len(text))}


def read_tfvars(text: str) -> dict:
    """What the import plan needs from homelab.auto.tfvars: the VMIDs and keys it has, and the defaults."""
    masked, blocks = top(text)
    ids = {int(m.group(1)) for m in re.finditer(r"(?<![\w])vm_id[ \t]*=[ \t]*(\d+)", masked)}
    keys = {}
    for kind in ("vms", "containers"):
        s, e = blocks.get(kind, (0, 0))
        keys[kind] = {k for k, _, _ in assignments(text, masked, s + 1, e - 1)} if masked[s:s + 1] == "{" else set()
    d = {}
    s, e = blocks.get("defaults", (0, 0))
    if masked[s:s + 1] == "{":
        for k, vs, ve in assignments(text, masked, s + 1, e - 1):
            raw = text[vs:ve]
            try:
                d[k] = json.loads(raw) if raw.startswith(('"', "[")) else raw
            except ValueError:
                d[k] = raw
    return {"ids": ids, "keys": keys, "defaults": d, "has_defaults": "defaults" in blocks}


def entry_object(variables_tf: str, masked: str, kind: str) -> tuple[int, int] | None:
    """The span inside the braces of the `vms` / `containers` variable's object({ … }) type."""
    m = re.search(r'variable[ \t]+"' + kind + r'"[ \t]*\{', variables_tf)
    if not m:
        return None
    o = masked.find("object(", m.end())
    b = masked.find("{", o) if o >= 0 else -1
    e = closing(masked, b) if b >= 0 else -1
    return (b + 1, e) if e > b >= 0 else None


def entry_attributes(variables_tf: str) -> dict[str, set[str]]:
    """{vms|containers: attribute names} of the environment's variables.tf: an older repo lacks the newer ones."""
    masked = mask(variables_tf)
    out = {}
    for kind in ("vms", "containers"):
        span = entry_object(variables_tf, masked, kind)
        if span:
            out[kind] = {k for k, _, _ in assignments(variables_tf, masked, *span)}
    return out


UNREAD = object()   # an optional() default the script can't read: the attribute is always written


def literal(raw: str):
    """An HCL literal (bool, number, string, list of those) as Python; null as None; else UNREAD."""
    raw = raw.strip()
    if raw in ("true", "false"):
        return raw == "true"
    if raw == "null":
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return UNREAD


def object_defaults(text: str, masked: str, start: int, end: int, prefix: str = "") -> dict[str, object]:
    """{name: default} of the `optional(type, default)` attributes inside an object type's braces; the fields of a
    nested list(object({ … })) as "name.field" (extra_disks.cache). An optional() without a default (or null)
    is left out: the template's default applies."""
    out = {}
    for name, vs, ve in assignments(text, masked, start, end):
        m = re.match(r"optional[ \t]*\(", masked[vs:ve])
        if not m:
            continue
        o = vs + m.end() - 1
        c = closing(masked, o)
        if c < 0:
            continue
        depth, comma = 0, -1
        for i in range(o + 1, c):
            if masked[i] in "{[(":
                depth += 1
            elif masked[i] in "}])":
                depth -= 1
            elif masked[i] == "," and depth == 0:
                comma = i
                break
        type_end = comma if comma >= 0 else c
        ob = masked.find("object(", o, type_end)
        b = masked.find("{", ob, type_end) if ob >= 0 else -1
        e = closing(masked, b) if b >= 0 else -1
        if e > b >= 0 and not prefix:
            out.update(object_defaults(text, masked, b + 1, e, f"{name}."))
        if comma >= 0:
            value = literal("".join(" " if m == " " and not t.isspace() else t   # comments left out
                                    for t, m in zip(text[comma + 1:c], masked[comma + 1:c])))
            if value is not None:
                out[prefix + name] = value
    return out


def entry_defaults(variables_tf: str) -> dict[str, dict[str, object]]:
    """{vms|containers: {attribute: default}} of the environment's variables.tf: the optional() defaults a site may
    have changed from the template's (GitHub issue #321)."""
    masked = mask(variables_tf)
    out = {}
    for kind in ("vms", "containers"):
        span = entry_object(variables_tf, masked, kind)
        if span:
            out[kind] = object_defaults(variables_tf, masked, *span)
    return out


# --- Proxmox config ---------------------------------------------------------------------------------------------

def options(value) -> tuple[str, dict[str, str]]:
    """'local-zfs:vm-101-disk-0,size=32G,ssd=1' → ('local-zfs:vm-101-disk-0', {size: 32G, ssd: 1})."""
    first, opts = "", {}
    for i, part in enumerate(str(value or "").split(",")):
        if "=" in part:
            k, v = part.split("=", 1)
            opts[k.strip()] = v.strip()
        elif i == 0:
            first = part.strip()
    return first, opts


def gib(size: str | None) -> float | None:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT]?)", str(size or "").strip())
    if not m:
        return None
    return float(m.group(1)) * {"K": 1 / 1024**2, "M": 1 / 1024, "G": 1, "T": 1024, "": 1 / 1024**3}[m.group(2)]


def whole(x: float | None) -> int | None:
    return int(round(x)) if x is not None and abs(x - round(x)) < 1e-9 and x >= 1 else None


def flag(opts: dict, key: str) -> bool:
    return str(opts.get(key, "0")) in ("1", "on", "true")


def num(value, default: int) -> int:
    m = re.search(r"(?:^|current=)(\d+)", str(value or ""))
    return int(m.group(1)) if m else default


def tags(g: dict) -> list[str]:
    return sorted({t for t in re.split(r"[;, ]+", str(g.get("tags") or "")) if t and t != "tofu"})


def description(conf: dict) -> tuple[str | None, str | None]:
    """(description, note): the snapshot keeps the first 300 characters, marked untrusted."""
    d = conf.get("description")
    if d is None:
        return None, None
    d = str(d)
    d = d[len("[untrusted] "):] if d.startswith("[untrusted] ") else d
    if d.endswith("…") and len(d) >= 301:
        return None, "description: longer than the snapshot keeps; copy it from Proxmox or the plan replaces it"
    return d, None


def nets(conf: dict) -> list[str]:
    return sorted((k for k in conf if re.fullmatch(r"net\d+", k)), key=lambda k: int(k[3:]))


class Entry:
    def __init__(self, g: dict, kind: str, key: str, ctx: dict | None = None):
        self.g, self.kind, self.key = g, kind, key
        self.env = ((ctx or {}).get("env_defaults") or {}).get(kind) or {}   # variables.tf optional() defaults
        self.attrs: list[tuple[str, object]] = []
        self.notes: list[str] = []       # what the first plan will still change
        self.comments: list[str] = []    # other lines above the entry (why a setting is there, suggestions)
        self.blockers: list[str] = []    # why it can't be an entry

    def set(self, name: str, value):
        self.attrs.append((name, value))

    def keep(self, name: str, live, template, out: dict | None = None, key: str | None = None):
        """The live value as attribute `name` (or out[name]: an extra_disks / extra_nics item, key "extra_disks.x")
        unless it equals the environment's effective default: its variables.tf optional() default, else the
        template's (GitHub issue #321). live is Proxmox's effective value, None when unset there and the entry
        can't express that: a note then, where the environment's default sets something."""
        key = key or name
        want = self.env.get(key, template)
        if want is not UNREAD and live == want and type(live) is type(want):
            return
        if live is None:
            if want is not UNREAD and want is not None:
                self.notes.append(f"{key}: unset in Proxmox, but this environment's variables.tf defaults it to "
                                  f"{hcl(want)}, which the plan sets")
            return
        if out is None:
            self.set(name, live)
        else:
            out[name] = live


def common(e: Entry, conf: dict):
    g = e.g
    desc, note = description(conf)
    if desc is not None:
        e.set("description", desc)
    if note:
        e.notes.append(note)
    t = tags(g)
    if t:
        e.set("tags", t)
    e.keep("started", g.get("status") == "running", True)
    e.keep("on_boot", flag(conf, "onboot"), True)
    e.keep("protection", flag(conf, "protection"), False)
    if conf.get("startup"):
        names, start, parts = {"order": "order", "up": "up_delay", "down": "down_delay"}, {}, \
            str(conf["startup"]).split(",")
        for part in parts:   # [order=]N,up=N,down=N
            k, _, v = part.strip().rpartition("=")
            if k in ("", "order", "up", "down") and re.fullmatch(r"\d+", v):
                start[names[k or "order"]] = int(v)
        if len(start) == len(parts):
            e.set("startup", start)
        else:
            e.notes.append(f"startup {conf['startup']}: not order, up and down in seconds, the plan removes it")


def network(e: Entry, conf: dict, ctx: dict, nic: str, ip: str | None, gw: str | None, ip6: str | None,
            gw6: str | None = None, pos: int = 0, gw_elsewhere: bool = False):
    """bridge, vlan_id, mac_address, firewall, mtu, ipv4_* and ipv6_* of the NIC at position pos: the first one's
    as the entry's attributes, a later one's as an extra_nics item (returned). An extra NIC's gateways are its own
    (no defaults); a VM's has no cloud-init settings unless ipconfigN has an address (dhcp included). The first NIC
    without a gateway gets ipv4_gateway = "" (none) when another NIC has one (gw_elsewhere), else the default."""
    _, o = options(conf.get(nic))
    d, first, out = ctx["defaults"], pos == 0, {}
    if e.kind == "containers" and not first and o.get("name") != f"eth{pos}":
        out["name"] = o.get("name") or ""
    bridge = o.get("bridge")
    if bridge and bridge != d.get("bridge"):
        out["bridge"] = bridge
    if o.get("tag"):
        out["vlan_id"] = int(o["tag"])
    if o.get("trunks"):
        e.blockers.append(f"{nic} carries VLAN trunks ({o['trunks']}): the modules set one tag")
    mac = o.get("hwaddr") or next((v for k, v in o.items() if MAC_RE.match(v or "")), None)
    if mac:
        out["mac_address"] = mac
    pre = "" if first else "extra_nics."   # the environment's default of the attribute or the extra_nics field
    if e.kind == "vms" and not first:
        model = next((k for k, v in o.items() if MAC_RE.match(v)), options(conf.get(nic))[0])
        if model not in VM_NIC_MODELS:
            e.blockers.append(f"{nic} model {model or 'unknown'}: not one the module knows")
        else:
            e.keep("model", model, "virtio", out, pre + "model")
    e.keep("firewall", flag(o, "firewall"), False, out, pre + "firewall")
    for k in ("mtu", "queues") if e.kind == "vms" else ("mtu",):
        n = int(o[k]) if re.fullmatch(r"\d+", o.get(k) or "") and int(o[k]) > 0 else None
        e.keep(k, n, None, out, pre + k)
    if e.kind == "vms" and not first:
        e.keep("disconnected", flag(o, "link_down"), False, out, pre + "disconnected")
    for k in ("rate",) + (("link_down",) if first or e.kind == "containers" else ()) + (
            ("queues",) if e.kind == "containers" else ()):
        if o.get(k) not in (None, "", "0"):
            e.notes.append(f"{nic} {k}={o[k]}: the modules don't set it, the plan removes it")
    if ip and ip not in ("dhcp", "manual"):
        out["ipv4_address"] = ip
        if gw and (gw != d.get("ipv4_gateway") or not first):
            out["ipv4_gateway"] = gw
        elif not gw and d.get("ipv4_gateway") and first and gw_elsewhere:
            out["ipv4_gateway"] = ""   # the default route is on another NIC: none here, not the default gateway
        elif not gw and d.get("ipv4_gateway") and first:
            e.notes.append("no gateway in Proxmox: the entry gets defaults.ipv4_gateway")
    elif ip == "dhcp" and e.kind == "vms" and not first:   # an extra VM NIC has no ipconfigN by default
        out["ipv4_address"] = "dhcp"
    elif ip == "manual" or (not ip and e.kind == "containers" and not first):
        e.notes.append(f"{nic} {'ip=manual' if ip else 'has no IPv4 setting'}: the modules set dhcp")
    if ip6 == "manual":
        e.notes.append(f"{nic} ip6=manual: the modules set no IPv6, the plan removes it")
    elif ip6:   # "auto" (SLAAC), "dhcp" or address/prefix, as the modules take it
        out["ipv6_address"] = ip6
        if ip6 not in ("auto", "dhcp"):
            if gw6 and (gw6 != d.get("ipv6_gateway") or not first):
                out["ipv6_gateway"] = gw6
            elif not gw6 and d.get("ipv6_gateway") and first:
                e.notes.append("no IPv6 gateway in Proxmox: the entry gets defaults.ipv6_gateway")
    if first:
        for k, v in out.items():
            e.set(k, v)
    return out


def nic_slots(e: Entry, conf: dict, what: str) -> list[str]:
    """The guest's netN keys; a blocker when they are not net0, net1, ... without a gap (the provider numbers the
    modules' NICs by position)."""
    n = nets(conf)
    if not n:
        e.blockers.append(f"no {what}: the module has at least one")
    elif n != [f"net{i}" for i in range(len(n))]:
        e.blockers.append(f"{what}s {', '.join(n)} have a gap: the module numbers them net0, net1, ... in list "
                          "order")
    return n


def vm_entry(g: dict, ctx: dict) -> Entry:
    conf, d = g.get("config") or {}, ctx["defaults"]
    e = Entry(g, "vms", g.get("name") or "", ctx)
    e.set("vm_id", g["vmid"])
    e.set("template_vm_id", g["vmid"])   # imported, not cloned: the module ignores `clone` after creation
    if g.get("node") and g["node"] != d.get("node"):
        e.set("node", g["node"])
    e.set("cores", num(conf.get("cores"), 1))
    e.set("memory_mib", num(conf.get("memory"), 512))
    e.keep("sockets", num(conf.get("sockets"), 1), 1)
    cputype, copts = options(conf.get("cpu"))
    cputype = copts.get("cputype", cputype) or "kvm64"
    e.set("cpu_type", cputype)
    e.keep("cpu_flags", [f for f in (copts.get("flags") or "").split(";") if f] or None, None)
    e.keep("numa", flag(conf, "numa"), False)
    balloon = str(conf.get("balloon") or "")
    e.keep("memory_floating_mib", int(balloon) if re.fullmatch(r"\d+", balloon) and int(balloon) > 0 else None,
           None)
    e.keep("tablet_device", str(conf.get("tablet", "1")) != "0", True)
    agent_on, aopts = options(conf.get("agent"))
    if agent_on != "1" and not flag(aopts, "enabled"):
        e.notes.append("guest agent off: the module turns it on")
    e.keep("agent_trim", flag(aopts, "fstrim_cloned_disks"), False)
    for k in ("type", "freeze-fs-on-backup"):
        if k in aopts:
            e.notes.append(f"agent {k}={aopts[k]}: the module doesn't set it")
    e.keep("scsi_hardware", str(conf.get("scsihw") or "lsi"), "virtio-scsi-single")
    ostype = str(conf.get("ostype") or "other")
    if ostype not in VM_OS_TYPES:
        e.blockers.append(f"OS type {ostype}: not one the provider knows")
    else:
        e.keep("os_type", ostype, "l26")
    # the provider reads a setting equal to its own default as absent when it imports: the first plan writes it again
    if ostype == "other":
        e.notes.append(f"OS type other: {SAME_AGAIN}")
    if num(conf.get("memory"), 0) == 512 and str(conf.get("balloon") or "0") == "0" and not conf.get("hugepages"):
        e.notes.append(f"memory 512 MiB without ballooning: {SAME_AGAIN}")
    e.keep("machine", str(conf["machine"]) if conf.get("machine") else None, None)
    pci_devices(e, conf)
    usb = sorted(k for k in conf if re.fullmatch(r"usb\d+", k))
    if usb:
        e.blockers.append("USB passthrough (" + ", ".join(usb) + "): the module has none")

    # disks: scsi0 is the root disk, scsi1-30 / virtio / sata are extra_disks, IDE holds CD-ROM or cloud-init
    datastore = d.get("datastore")
    if "scsi0" not in conf or "media=cdrom" in str(conf.get("scsi0")):
        first = next((k for k in sorted(conf, key=disk_order) if DISK_RE.match(k)
                      and "media=cdrom" not in str(conf[k])), None)
        e.blockers.append(f"root disk {first or 'none'}: the module's root disk is scsi0")
    else:
        vol, o = options(conf["scsi0"])
        store = vol.split(":", 1)[0]
        if store != datastore or ctx["node_datastores"] or not datastore:
            e.set("datastore", store)
        datastore = store
        size = whole(gib(o.get("size")))
        if size is None:
            e.blockers.append(f"scsi0 size {o.get('size')}: not a whole number of GiB")
        else:
            e.set("disk_gib", size)
        for k, v in disk_options(e, "scsi0", o, root=True).items():
            e.set(f"disk_{k}", v)
    extra, cloudinit, cdrom = [], False, None
    for k in sorted(conf, key=disk_order):
        if not DISK_RE.match(k) or k == "scsi0":
            continue
        vol, o = options(conf[k])
        if "cloudinit" in vol:
            cloudinit = True
            if k != "ide2":
                e.notes.append(f"cloud-init drive on {k}: the module keeps it on ide2")
            continue
        if o.get("media") == "cdrom":
            if k == "ide2":
                cdrom = vol or "none"
            else:
                e.notes.append(f"CD-ROM on {k}: the module has none, the plan removes it")
            continue
        if not VM_EXTRA_RE.match(k):
            e.blockers.append(f"disk on {k}: extra disks can be scsi1-30, virtio0-15 or sata0-5")
            continue
        size = whole(gib(o.get("size")))
        if size is None:
            e.blockers.append(f"{k} size {o.get('size')}: not a whole number of GiB")
            continue
        if o.get("format") not in (None, "raw"):
            e.blockers.append(f"{k} format {o['format']}: the module's extra disks are raw")
            continue
        disk = {"interface": k, "size_gib": size}
        store = vol.split(":", 1)[0]
        if store != datastore:
            disk["datastore"] = store
        disk.update(disk_options(e, k, o, root=False))
        extra.append(disk)
    if extra:
        e.set("extra_disks", extra)
    firmware(e, conf, datastore)
    e.keep("cloud_init_drive", cloudinit, True)   # false: its network and DNS settings come from the guest
    if not cloudinit:
        e.keep("cdrom", cdrom, None)
    elif cdrom:
        e.notes.append(f"CD-ROM on ide2 ({cdrom}) next to a cloud-init drive: the module has no CD-ROM then")
    serials = sorted(k for k in conf if re.fullmatch(r"serial\d+", k))
    if not serials or serials == ["serial0"] and conf["serial0"] == "socket":
        e.keep("serial_socket", bool(serials), True)
    else:
        e.notes.append(f"serial ports {', '.join(f'{k} {conf[k]}' for k in serials)}: the module has one, "
                       "serial0 socket")

    n = nic_slots(e, conf, "network device")
    if n:
        first, o = options(conf[n[0]])
        model = next((k for k, v in o.items() if MAC_RE.match(v)), first)
        if model != "virtio":
            e.blockers.append(f"{n[0]} model {model or 'unknown'}: the module sets virtio, the guest sees a new NIC")
        extra, ics = [], [options(conf.get(f"ipconfig{k[3:]}"))[1] for k in n]
        for pos, k in enumerate(n):
            ic = ics[pos]
            nic = network(e, conf, ctx, k, ic.get("ip"), ic.get("gw"), ic.get("ip6"), ic.get("gw6"), pos,
                          any(c.get("gw") for c in ics[1:]))
            if pos:
                extra.append(nic)
        if extra:
            e.set("extra_nics", extra)
        if cloudinit:
            servers = str(conf.get("nameserver") or "").split()
            if servers and servers != d.get("dns_servers"):
                e.notes.append("cloud-init DNS servers differ from defaults.dns_servers, which the module sets")
    common(e, conf)
    if ostype.startswith("win"):   # GitHub issue #288: else Linux plays on site_<name> reach it over plain SSH
        e.set("ansible_groups", ["windows"])
        e.comments.append(f"ansible_groups windows: OS type {ostype}, so the Linux playbooks skip it (:!windows) "
                          "and group_vars/windows.yml sets its connection")
    return e


PCI_OPTIONS = {"mapping", "pcie", "rombar", "romfile", "x-vga"}


def pci_devices(e: Entry, conf: dict):
    """hostpci0, hostpci1, ... as pci_devices (the module numbers them in list order). Only resource mappings: a raw
    device ID needs root@pam, which the skill's tokens are not. A device pins the VM to its node: the entry names
    it."""
    keys = sorted((k for k in conf if re.fullmatch(r"hostpci\d+", k)), key=lambda k: int(k[7:]))
    if not keys:
        return
    if keys != [f"hostpci{i}" for i in range(len(keys))]:
        e.blockers.append(f"PCI devices {', '.join(keys)} have a gap: the module numbers them hostpci0, hostpci1, "
                          "... in list order")
        return
    out = []
    for k in keys:
        first, o = options(conf[k])
        if not o.get("mapping"):
            e.blockers.append(f"{k} passes a raw PCI device ({o.get('host') or first}): the modules take only "
                              "resource mappings (a raw ID needs root@pam). `pve_pci_mapping.py plan "
                              f"{e.g['vmid']}` prints the steps that switch {k} to a mapping (the user runs them), "
                              "then take a new snapshot (references/proxmox.md \"PCI passthrough\")")
            continue
        if o.get("mdev"):
            e.blockers.append(f"{k} mediated device {o['mdev']}: the module has none")
            continue
        dev = {"mapping": o["mapping"]}
        if flag(o, "pcie"):
            dev["pcie"] = True
        if o.get("rombar", "1") != "0":
            dev["rombar"] = True       # Proxmox's default; left out, the provider writes rombar=0
        if o.get("romfile"):
            dev["rom_file"] = o["romfile"]
        if flag(o, "x-vga"):
            dev["xvga"] = True
        for opt in sorted(set(o) - PCI_OPTIONS):
            e.notes.append(f"{k} {opt}={o[opt]}: the module doesn't set it (unchanged now; a later change of the "
                           "device drops it)")
        out.append(dev)
    if len(out) == len(keys):
        e.set("pci_devices", out)
        if not any(n == "node" for n, _ in e.attrs):
            e.attrs.insert(2, ("node", e.g["node"]))   # the variables refuse devices without the VM's node


def firmware(e: Entry, conf: dict, datastore: str | None):
    """bios, efi_disk and tpm_state as the provider reads them on import (an EFI disk without efitype is 2m, a TPM
    state without version v2.0, the module's default); their storage only where it isn't the root disk's."""
    bios = str(conf.get("bios") or "seabios")
    if bios not in ("seabios", "ovmf"):
        e.blockers.append(f"bios {bios}: the module knows seabios and ovmf")
    else:
        e.keep("bios", bios, "seabios")
    for key, name in (("efidisk0", "efi_disk"), ("tpmstate0", "tpm_state")):
        if key not in conf:
            continue
        vol, o = options(conf[key])
        disk = {}
        store = vol.split(":", 1)[0]
        if store != datastore:
            disk["datastore"] = store
        if key == "efidisk0":
            disk["type"] = o.get("efitype", "2m").lower()
            if disk["type"] not in ("2m", "4m"):
                e.blockers.append(f"{key} efitype={disk['type']}: the module knows 2m and 4m")
            if flag(o, "pre-enrolled-keys"):
                disk["pre_enrolled_keys"] = True
        elif o.get("version"):
            disk["version"] = o["version"]
            if disk["version"] not in ("v1.2", "v2.0"):
                e.blockers.append(f"{key} version={disk['version']}: the module knows v2.0 and v1.2")
        e.set(name, disk)


def disk_order(k: str):
    m = re.fullmatch(r"([a-z]+)(\d+)", k)
    return (m.group(1), int(m.group(2))) if m else (k, 0)


CACHE_MODES = {"directsync", "writethrough", "writeback", "unsafe"}


def disk_options(e: Entry, k: str, o: dict, root: bool) -> dict:
    """The disk's options where they differ from the environment's defaults (the template's: root disk discard on,
    iothread, ssd, cache none, backup; extra disks the same without ssd), as the entry's disk_* attributes or
    extra_disks fields."""
    out = {}
    pre = "disk_" if root else "extra_disks."
    e.keep("discard", "on" if o.get("discard") == "on" else "ignore", "on", out, pre + "discard")
    e.keep("iothread", flag(o, "iothread"), True, out, pre + "iothread")
    e.keep("ssd", flag(o, "ssd"), root, out, pre + "ssd")
    if o.get("cache") in CACHE_MODES or o.get("cache") in (None, "none"):
        e.keep("cache", o.get("cache") or "none", "none", out, pre + "cache")
    else:
        e.notes.append(f"{k} cache={o['cache']}: the module doesn't know it")
    e.keep("backup", str(o.get("backup", "1")) != "0", True, out, pre + "backup")
    if str(o.get("replicate", "1")) == "0":
        e.notes.append(f"{k} replicate=0: the module sets replicate=1")
    for kk in ("aio", "mbps_rd", "mbps_wr", "iops_rd", "iops_wr", "serial", "wwn", "ro"):
        if o.get(kk):
            e.notes.append(f"{k} {kk}={o[kk]}: the module doesn't set it")
    return out


MP_FLAGS = {"backup": "backup", "ro": "read_only", "acl": "acl", "quota": "quota", "replicate": "replicate",
            "shared": "shared"}


def mount_points(e: Entry, conf: dict) -> list[dict]:
    """The container's mp0, mp1, ... as mount_points entries (the module numbers them in list order)."""
    keys = sorted((k for k in conf if re.fullmatch(r"mp\d+", k)), key=lambda k: int(k[2:]))
    if keys != [f"mp{i}" for i in range(len(keys))]:
        e.blockers.append("mount points " + ", ".join(keys) + " have a gap: the module numbers them mp0, mp1, ... "
                          "in list order")
        return []
    out = []
    for k in keys:
        vol, o = options(conf[k])
        mp = {"volume": vol, "path": o.get("mp", "")}
        if not vol or not mp["path"].startswith("/"):
            e.blockers.append(f"{k} {conf[k]}: no volume or path")
            continue
        if "size" in o or not vol.startswith("/"):   # a volume (a host path: a bind mount, usually no size)
            size = whole(gib(o.get("size")))
            if size is None:
                e.blockers.append(f"{k} size {o.get('size')}: not a whole number of GiB")
                continue
            mp["size_gib"] = size
        for opt, name in MP_FLAGS.items():
            if opt in o:
                mp[name] = flag(o, opt)
        if o.get("mountoptions"):
            mp["mount_options"] = [m for m in o["mountoptions"].split(";") if m]
        for opt in sorted(set(o) - set(MP_FLAGS) - {"mp", "size", "mountoptions"}):
            e.notes.append(f"{k} {opt}={o[opt]}: the module doesn't set it")
        out.append(mp)
    return out


DEV_OPTIONS = {"mode": "mode", "uid": "uid", "gid": "gid", "deny-write": "deny_write"}


def device_passthroughs(e: Entry, conf: dict) -> list[dict]:
    """The container's dev0, dev1, ... as device_passthroughs entries (the module numbers them in list order;
    GitHub issue #319). Only root@pam may add or change them, so the entry copies them exactly."""
    keys = sorted((k for k in conf if re.fullmatch(r"dev\d+", k)), key=lambda k: int(k[3:]))
    if keys != [f"dev{i}" for i in range(len(keys))]:
        e.blockers.append("devices " + ", ".join(keys) + " have a gap: the module numbers them dev0, dev1, ... in "
                          "list order")
        return []
    out = []
    for k in keys:
        first, o = options(conf[k])
        path = o.get("path") or first
        if not path.startswith("/dev/"):
            e.blockers.append(f"{k} {conf[k]}: no device path under /dev/")
            continue
        dev = {"path": path}
        for opt, name in DEV_OPTIONS.items():
            if opt not in o:
                continue
            if opt == "deny-write":
                dev[name] = flag(o, opt)
            elif opt == "mode":
                dev[name] = o[opt]
            elif re.fullmatch(r"\d+", o[opt]):
                dev[name] = int(o[opt])
            else:
                e.blockers.append(f"{k} {opt}={o[opt]}: not a number")
        for opt in sorted(set(o) - set(DEV_OPTIONS) - {"path"}):
            e.notes.append(f"{k} {opt}={o[opt]}: the module doesn't set it")
        out.append(dev)
    return out


def lxc_entry(g: dict, ctx: dict) -> Entry:
    conf, d = g.get("config") or {}, ctx["defaults"]
    e = Entry(g, "containers", str(conf.get("hostname") or g.get("name") or ""), ctx)
    e.set("vm_id", g["vmid"])
    e.set("template_file_id", NO_TEMPLATE_FILE)   # imported: the module ignores it after creation
    ostype = str(conf.get("ostype") or "unmanaged")
    if ostype not in LXC_OS_TYPES:
        e.blockers.append(f"OS type {ostype}: not one the provider knows")
    else:
        e.keep("os_type", ostype, "debian")
    if g.get("node") and g["node"] != d.get("node"):
        e.set("node", g["node"])
    if conf.get("cores") is None:
        e.notes.append("no core limit in Proxmox: the entry sets 1 core")
    e.set("cores", num(conf.get("cores"), 1))
    e.set("memory_mib", num(conf.get("memory"), 512))
    e.set("swap_mib", num(conf.get("swap"), 512))
    vol, o = options(conf.get("rootfs"))
    store = vol.split(":", 1)[0]
    default_store = d.get("lxc_datastore") or d.get("datastore")
    if store and (store != default_store or ctx["node_datastores"] or not default_store):
        e.set("datastore", store)
    size = whole(gib(o.get("size")))
    if size is None:
        e.blockers.append(f"rootfs size {o.get('size')}: not a whole number of GiB")
    else:
        e.set("disk_gib", size)
    for k in ("acl", "quota", "replicate"):   # mountoptions: the provider keeps them (no change in the plan)
        if o.get(k) and not (k == "replicate" and o[k] == "1"):
            e.notes.append(f"rootfs {k}={o[k]}: the module doesn't set it")
    mps = mount_points(e, conf)
    if mps:
        e.set("mount_points", mps)
    devs = device_passthroughs(e, conf)
    if devs:
        e.set("device_passthroughs", devs)
    e.keep("unprivileged", flag(conf, "unprivileged"), True)
    if not conf.get("features"):      # no features line: the module would add one; nesting = false for an older
        e.keep("nesting", False, True)   # template without the features attribute
        e.keep("features", False, True)
    else:
        _, feats = options(conf.get("features"))
        e.keep("nesting", flag(feats, "nesting"), True)
        e.keep("features", True, True)
        for k in ("keyctl", "fuse", "mknod"):
            e.keep(k, flag(feats, k), False)
        e.keep("mount_types", [t for t in (feats.get("mount") or "").split(";") if t] or None, None)
        for k, v in feats.items():
            if k not in ("nesting", "keyctl", "fuse", "mknod", "mount") and v not in ("0", ""):
                e.notes.append(f"feature {k}={v}: the module doesn't set it, the plan removes it")
    # the console block: else the first plan removes Proxmox's defaults from the state (tty, 2 ttys)
    e.set("console_mode", str(conf.get("cmode") or "tty"))
    e.keep("tty_count", int(conf["tty"]) if re.fullmatch(r"\d+", str(conf.get("tty") or "")) else 2, 2)
    e.keep("console", str(conf.get("console", "1")) != "0", True)
    if conf.get("arch") not in (None, "amd64"):
        e.notes.append(f"arch {conf['arch']}: the module doesn't set it")
    n = nic_slots(e, conf, "network interface")
    if n:
        _, no = options(conf[n[0]])
        if no.get("name", "eth0") != "eth0":
            e.blockers.append(f"interface name {no.get('name')}: the module names the first one eth0")
        extra, nos = [], [options(conf[k])[1] for k in n]
        for pos, k in enumerate(n):
            no = nos[pos]
            nic = network(e, conf, ctx, k, no.get("ip"), no.get("gw"), no.get("ip6"), no.get("gw6"), pos,
                          any(c.get("gw") for c in nos[1:]))
            if pos:
                extra.append(nic)
        if extra:
            e.set("extra_nics", extra)
    e.keep("dns_servers", str(conf.get("nameserver") or "").split(), [])
    e.keep("dns_domain", str(conf["searchdomain"]) if conf.get("searchdomain") else None, None)
    common(e, conf)
    return e


# --- discovery: suggested tags (GitHub issue #287) --------------------------------------------------------------

OS_TAGS = {"red hat": "rhel", "microsoft windows": "windows"}   # OS names whose first word is no good tag


def os_tag(name) -> str | None:
    """'Debian 13.8' / 'Debian GNU/Linux 13 (trixie)' → 'debian'."""
    name = " ".join(str(name or "").lower().split())
    tag = next((t for prefix, t in OS_TAGS.items() if name.startswith(prefix)), None)
    if not tag:
        tag = re.sub(r"[^a-z0-9_-]+", "", (name.split() or [""])[0])
    return tag or None


def discovery_hosts(root: Path) -> dict[str, dict]:
    """{inventory host: {"os": tag or None, "runtimes": [...]}} of what discovery knows for sure about each host:
    the OS (updates.json `os`, else the `@@os` section of security.json) and container runtimes (containers.json).
    Purpose is never guessed."""
    def hosts(kind: str) -> dict:
        try:
            doc = json.loads(hmlib.discovery_file(root, kind).read_text())
        except (OSError, ValueError):
            return {}
        h = doc.get("hosts") if isinstance(doc, dict) else None
        return h if isinstance(h, dict) else {}
    out: dict[str, dict] = {}
    for name, h in hosts("security").items():
        lines = [str(x) for x in (h.get("output") or [])] if isinstance(h, dict) else []
        section, os_name = "", None
        for line in lines:
            if line.startswith("@@"):
                section = line
            elif section == "@@os" and line.startswith("name|"):
                os_name = line[len("name|"):]
                break
        out.setdefault(name, {"os": None, "runtimes": []})["os"] = os_tag(os_name)
    for name, h in hosts("updates").items():
        tag = os_tag(h.get("os")) if isinstance(h, dict) else None
        rec = out.setdefault(name, {"os": None, "runtimes": []})
        rec["os"] = tag or rec["os"]
    for name, h in hosts("containers").items():
        rt = h.get("runtimes") if isinstance(h, dict) else None
        out.setdefault(name, {"os": None, "runtimes": []})["runtimes"] = sorted(
            {t for t in (re.sub(r"[^a-z0-9_-]+", "", str(r).lower()) for r in rt or []) if t})
    return out


def suggested_tags(e: Entry, known: dict | None) -> list[str]:
    """Tags for a guest without Proxmox tags that discovery knows (known: its discovery_hosts record): its OS (an
    LXC's ostype when discovery has no OS) and container runtimes."""
    if known is None or tags(e.g):
        return []
    os_name = known.get("os")
    if not os_name and e.kind == "containers":
        ostype = str((e.g.get("config") or {}).get("ostype") or "")
        os_name = ostype if ostype not in ("", "unmanaged") else None
    return [t for t in dict.fromkeys(([os_name] if os_name else []) + list(known.get("runtimes") or [])) if t]


# --- the ansible_hosts output (GitHub issue #289) ---------------------------------------------------------------

NOT_ANSIBLE_HOST = ("127.", "169.254.")   # agent addresses the proxmox-vm module's ipv4 output skips

def output_address(e: Entry) -> str | None:
    """The address the environment's ansible_hosts output computes for the entry, as the modules' ipv4 output does:
    the static address of the first NIC, else of the first extra NIC with one, else (VMs) the guest agent's first
    IPv4 address in its interface order that is neither loopback nor link-local (the module's rule, GitHub issue
    #323)."""
    attrs = dict(e.attrs)
    for ip in [attrs.get("ipv4_address")] + [n.get("ipv4_address") for n in attrs.get("extra_nics") or []]:
        if ip and ip != "dhcp":
            return ip.split("/")[0]
    if e.kind == "vms":
        for a in e.g.get("ips") or []:
            ip = str(a.get("ip") or "")
            if a.get("source") == "agent" and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip) and not ip.startswith(
                    NOT_ANSIBLE_HOST):
                return ip
    return None


def keep_ansible_host(e: Entry, host: tuple[str, dict] | None, supported: bool):
    """When the guest is already an Ansible host whose ansible_host differs from what the output would compute, the
    entry keeps it (ansible_host): tofu_hosts.yml loads after hosts.yml, so the computed one would win. An older
    variables.tf without the attribute: a note instead."""
    want = str((host[1].get("ansible_host") if host else None) or "")
    got = output_address(e)
    if not want or got is None or want.lower() == got.lower():
        return
    if supported:
        e.set("ansible_host", want)
        e.comments.append(f"ansible_host as Ansible host {host[0]} has it: the computed address would be {got}")
    else:
        e.notes.append(f"the ansible_hosts output would change ansible_host of {host[0]} from {want} to {got} "
                       "(no ansible_host attribute in this environment's variables.tf: older template, "
                       "references/opentofu.md \"Entry attributes\")")


def idmap_comment(e: Entry, supported: bool):
    """Custom lxc.idmap lines of an unprivileged container (GitHub issue #320): raw lxc.* keys reach root@pam only,
    never an API token, so neither the snapshot nor the plan before the import can see them. Left out of the entry,
    the provider removes them, and the container's files map to other host ids."""
    conf = f"/etc/pve/lxc/{e.g['vmid']}.conf"
    if supported:
        e.comments.append(f"unprivileged: custom lxc.idmap lines are invisible to the API token. Check {conf} on "
                          "the node as root and copy any into idmaps in their order, e.g. idmaps = [{ type = "
                          "\"uid\", container_id = 0, host_id = 100000, size = 65536 }], or the plan removes them")
    else:
        e.comments.append(f"unprivileged: custom lxc.idmap lines are invisible to the API token, and this "
                          "environment's variables.tf has no idmaps (older template; init_repo.py --sync-managed "
                          f"updates it): if {conf} on the node has any, the plan would remove them. Check it as "
                          "root before the import")


# --- output -----------------------------------------------------------------------------------------------------

def hcl(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(hcl(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{k} = {hcl(v)}" for k, v in value.items()) + " }" if value else "{}"
    s = json.dumps(str(value), ensure_ascii=False)
    return s.replace("${", "$${").replace("%{", "%%{")   # no template sequences: Proxmox text stays literal


def one_line(text: str) -> str:
    """A note for a comment line: values from Proxmox must not start a new line of HCL."""
    return " ".join(str(text).split())


def render_entry(e: Entry, indent: str = "  ") -> str:
    lines = [f"{indent}# {e.g['vmid']} {e.key}" + (": imported as is" if not e.notes else
                                                    ": the first plan will also change")]
    lines += [f"{indent}#   - {one_line(n)}" for n in e.notes]
    lines += [f"{indent}# {one_line(c)}" for c in e.comments]
    lines.append(f"{indent}{hcl(e.key)} = {{")
    multi = [isinstance(v, list) and len(v) > 1 and all(isinstance(x, dict) for x in v) for _, v in e.attrs]
    width = 0
    for i, (n, v) in enumerate(e.attrs):
        if multi[i]:   # one object per line; like tofu fmt, the `=` of single-line runs around it align apart
            lines.append(f"{indent}  {n} = [")
            lines += [f"{indent}    {hcl(x)}," for x in v]
            lines.append(f"{indent}  ]")
            continue
        if i == 0 or multi[i - 1]:
            run = next((j for j in range(i, len(e.attrs)) if multi[j]), len(e.attrs))
            width = max(len(m) for m, _ in e.attrs[i:run])
        lines.append(f"{indent}  {n.ljust(width)} = {hcl(v)}")
    lines.append(f"{indent}}}")
    return "\n".join(lines)


def address(e: Entry) -> str:
    return (f'module.vm[{hcl(e.key)}].proxmox_virtual_environment_vm.this' if e.kind == "vms"
            else f'module.lxc[{hcl(e.key)}].proxmox_virtual_environment_container.this')


def render_import(e: Entry) -> str:
    return f'import {{\n  to = {address(e)}\n  id = "{e.g["node"]}/{e.g["vmid"]}"\n}}'


IMPORTS_HEADER = ("# Generated by tofu_import_plan.py: adopt existing Proxmox guests (references/proxmox.md,\n"
                  "# \"Importing existing resources\"). Plan until each guest shows 1 to import and no replace;\n"
                  "# after the apply, remove the blocks (or this file) and commit.\n")


def insert_entries(text: str, kind: str, entries: list[str]) -> str:
    """text with the entries added at the end of the `kind = { … }` map (a new map when there is none)."""
    body = "\n\n".join(entries) + "\n"
    masked, blocks = top(text)
    span = blocks.get(kind)
    if not span or masked[span[0]] != "{":
        sep = "" if text.endswith("\n\n") or not text else ("\n" if text.endswith("\n") else "\n\n")
        return text + sep + f"{kind} = {{\n{body}}}\n"
    open_at, close_at = span[0], span[1] - 1
    line_start = text.rfind("\n", 0, close_at) + 1
    if text[line_start:close_at].strip() == "" and line_start > open_at:
        gap = "" if text[open_at + 1:line_start].strip() == "" else "\n"
        return text[:line_start] + gap + body + text[line_start:]
    return text[:close_at].rstrip() + "\n" + body + text[close_at:]


# --- main -------------------------------------------------------------------------------------------------------

def plan(cfg: dict, site_name: str | None, wanted: list[str], ansible: dict | None = None) -> dict:
    """ansible: the managed inventory's hosts (hmlib.load_ansible; read here when None), matched to the guests like
    guest_map.py does, for discovery's suggested tags."""
    root = Path(cfg["_root"])
    st = hmlib.site(cfg, site_name)
    env = hmlib.tofu_env(cfg, st["name"] or None)
    env_dir = root / "tofu" / "environments" / env
    tfvars = env_dir / "homelab.auto.tfvars"
    if not tfvars.is_file():
        raise hmlib.ConfigError(f"{tfvars.relative_to(root)} is missing (OpenTofu not set up for this site?).")
    snap = hmlib.site_part(hmlib.proxmox_snapshot_file(root), st, "proxmox_inventory.py --details")
    rerun = "proxmox_inventory.py --details" + (f" --site {st['name']}" if st["name"] else "")
    if not snap:
        raise hmlib.ConfigError(f"no Proxmox snapshot of site {hmlib.site_title(st)}: run {rerun}.")
    guests = snap.get("guests") or []
    if (snap.get("config_version") or 0) < CONFIG_VERSION or any(
            "config" not in g for g in guests if not g.get("template")):
        raise hmlib.ConfigError(f"the snapshot lacks guest configs this script copies (cpu type, protection, swap, "
                                f"DNS, an LXC's console): run {rerun} first.")
    text = tfvars.read_text()
    tv = read_tfvars(text)
    variables = env_dir / "variables.tf"
    vtext = variables.read_text() if variables.is_file() else ""
    supported = entry_attributes(vtext) if vtext else {}
    imports_file = env_dir / "imports.tf"
    imported = set(re.findall(r"^\s*to\s*=\s*(\S+)", imports_file.read_text(), re.M)) if imports_file.is_file() \
        else set()
    ctx = {"defaults": tv["defaults"], "node_datastores": "node_datastores" in tv["defaults"],
           "env_defaults": entry_defaults(vtext) if vtext else {}}

    found, already, templates, entries, blocked = set(), [], 0, [], []
    index, known = None, {}   # read once there is an entry
    used = {k: set(v) for k, v in tv["keys"].items()}
    for g in guests:
        ids = {str(g.get("vmid")), str(g.get("name") or "")}
        if wanted and not ids & set(wanted):
            continue
        found |= ids & set(wanted)
        if g.get("template"):
            templates += 1
            continue
        if g.get("vmid") in tv["ids"]:
            already.append(g)
            continue
        e = vm_entry(g, ctx) if g.get("type") == "vm" else lxc_entry(g, ctx)
        if not KEY_RE.match(e.key):
            e.blockers.insert(0, f"name {e.key!r} is not a valid map key / DNS name")
        elif e.key in used.get(e.kind, set()):
            e.blockers.insert(0, f"{e.kind} already has an entry named {e.key} (another VMID): rename one first")
        unsupported = [n for n, _ in e.attrs if e.kind in supported and n not in supported[e.kind]]
        if e.kind == "vms" and "disk_cache" not in supported.get("vms", {"disk_cache"}):   # extra disks: no options
            for n, v in e.attrs:
                if n == "extra_disks" and any(f in d for d in v for f in DISK_FIELDS):
                    unsupported.append("extra_disks options")
                    for d in v:
                        for f in DISK_FIELDS:
                            d.pop(f, None)
        if vtext and "rom_file" not in vtext and any("rom_file" in d for n, v in e.attrs if n == "pci_devices"
                                                     for d in v):
            e.blockers.append("pci_devices rom_file: not in this environment's variables.tf (older template; "
                              "init_repo.py --sync-managed updates it), the plan would remove the ROM file")
        if unsupported:
            attrs = dict(e.attrs)
            for n in unsupported:   # what an older template would change for the worse: no entry then
                why = {"mount_points": "the plan would remove them", "extra_nics": "the plan would remove the NICs",
                       "os_type": f"{attrs.get(n)} would become l26",
                       "bios": "the plan would switch the VM to SeaBIOS",
                       "efi_disk": "the plan would remove the EFI disk",
                       "tpm_state": "the plan would remove the TPM state",
                       "pci_devices": "the plan would remove the passed-through devices",
                       "device_passthroughs": "the plan would remove the devices",
                       "machine": "the default i440fx changes the guest's PCI layout" if "q35" in str(
                           attrs.get(n)) else ""}.get(n)
                if why:
                    e.blockers.append(f"{n}: not in this environment's variables.tf (older template; "
                                      f"init_repo.py --sync-managed updates it), {why}")
            e.attrs = [(n, v) for n, v in e.attrs if n not in unsupported]
            e.notes.append(f"{', '.join(unsupported)}: not in this environment's variables.tf (older template; "
                           "init_repo.py --sync-managed updates it), so the plan changes it")
        if e.blockers:
            blocked.append(e)
            continue
        if e.kind == "containers" and flag(g.get("config") or {}, "unprivileged"):
            idmap_comment(e, "idmaps" in supported.get("containers", {"idmaps"}))
        if index is None:
            index = inventory_index(hmlib.load_ansible(root)[0] if ansible is None else ansible)
            known = discovery_hosts(root)
        host = inventory_match(index, st["name"], g)
        suggest = suggested_tags(e, known.get(host[0]) if host else None)
        if suggest:
            e.comments.append("suggested tags (from discovery, not set): " + ", ".join(suggest))
        keep_ansible_host(e, host, "ansible_host" in supported.get(e.kind, {"ansible_host"}))
        used.setdefault(e.kind, set()).add(e.key)
        entries.append(e)
    missing = [w for w in wanted if w not in found]
    return {"site": st, "env": env, "env_dir": env_dir, "tfvars": tfvars, "text": text, "imports_file": imports_file,
            "imported": imported, "entries": entries, "blocked": blocked, "already": already,
            "templates": templates, "missing": missing, "has_defaults": tv["has_defaults"], "root": root}


def report(p: dict) -> str:
    rel = p["env_dir"].relative_to(p["root"])
    title = hmlib.site_title(p["site"])
    out = [f"# Site {title}: environment {rel}",
           f"# {len(p['entries'])} guest(s) to import, {len(p['blocked'])} the modules can't represent, "
           f"{len(p['already'])} already in homelab.auto.tfvars" + (f", {p['templates']} template(s) skipped"
                                                                     if p["templates"] else "") + "."]
    if not p["has_defaults"]:
        out.append("# homelab.auto.tfvars has no `defaults` block yet: fill it from homelab.yaml before planning.")
    if p["entries"]:
        out.append("# Every first plan also adds the tag `tofu` and the default description where a guest has none,")
        out.append("# and shows import noise that sets nothing on Proxmox: vm_id, timeout_start, migrate.")
        out += ["", f"# --- {rel}/imports.tf ---"]
        out += [render_import(e) for e in p["entries"]]
        for kind in ("vms", "containers"):
            es = [e for e in p["entries"] if e.kind == kind]
            if es:
                out += ["", f"# --- {rel}/homelab.auto.tfvars, inside {kind} = {{ … }} ---"]
                out += ["\n\n".join(render_entry(e) for e in es)]
    if p["blocked"]:
        out += ["", "# --- Not importable: leave unmanaged, and record why in docs/decisions.md ---"]
        for e in p["blocked"]:
            kind = "VM" if e.kind == "vms" else "container"
            out.append(one_line(f"# - {kind} {e.g['vmid']} {e.key or '(no name)'}: " + "; ".join(e.blockers)))
    for w in p["missing"]:
        out.append(f"# --guest {w}: no such guest in the snapshot of site {title}.")
    return "\n".join(out) + "\n"


def write(p: dict) -> list[str]:
    done = []
    new = [e for e in p["entries"] if address(e) not in p["imported"]]
    if new:
        f = p["imports_file"]
        old = f.read_text() if f.is_file() else IMPORTS_HEADER
        hmlib.atomic_write(f, old.rstrip("\n") + "\n\n" + "\n\n".join(render_import(e) for e in new) + "\n")
        done.append(f"{f.relative_to(p['root'])}: {len(new)} import block(s)")
    text = p["text"]
    for kind in ("vms", "containers"):
        es = [render_entry(e) for e in p["entries"] if e.kind == kind]
        if es:
            text = insert_entries(text, kind, es)
            done.append(f"{p['tfvars'].relative_to(p['root'])}: {len(es)} entr{'y' if len(es) == 1 else 'ies'} "
                        f"in {kind}")
    if text != p["text"]:
        hmlib.atomic_write(p["tfvars"], text)
    return done


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--site", help="the site (sites: in homelab.yaml); default: the default site")
    ap.add_argument("--guest", action="append", default=[], metavar="NAME|VMID",
                    help="only this guest (repeatable)")
    ap.add_argument("--write", action="store_true",
                    help="write imports.tf and add the entries to homelab.auto.tfvars (never changes existing ones)")
    a = ap.parse_args(argv)
    try:
        cfg = hmlib.load_config()
        p = plan(cfg, a.site, a.guest)
    except hmlib.ConfigError as e:
        print(f"tofu_import_plan: {e}", file=sys.stderr)
        return 3
    print(report(p), end="")
    if a.write:
        done = write(p)
        if done:
            print("\nWrote " + "; ".join(done) + ".\nNext: tofu fmt, then plan with the read-only token "
                  "(references/proxmox.md \"Importing existing resources\") and review each guest's changes.")
        else:
            print("\nNothing to write.")
    return 1 if p["missing"] else 0


if __name__ == "__main__":
    sys.exit(main())
