#!/usr/bin/env python3
"""Plan switching a VM's raw PCI passthrough (hostpciN: 0000:01:00,…) to a resource mapping (read-only).

    pve_pci_mapping.py plan <guest> [--id MAPPING] [--site NAME] [--json]

<guest> is a VMID or a VM name from the cluster. With the read-only token it reads the VM's config and the PCI
devices of its node (/nodes/<node>/hardware/pci) and, for every hostpciN that passes a raw device ID, prints the
exact steps the user runs as root on a node (the skill runs none of them, GitHub issue #318):
  1. `pvesh create /cluster/mapping/pci --id <id> --map node=…,path=…,id=…,subsystem-id=…,iommugroup=…` with the
     IDs Proxmox reports for the device (vendor:device, subsystem, IOMMU group): no typos. A hostpci value without a
     function (0000:01:00) passes every function of the device: the mapping's path names the device too, with the
     IDs of its first function, as Proxmox's "all functions" does; the functions are listed for the record.
  2. The Mapping.Use role and ACLs the provisioning token needs (docs/proxmox-tokens.md "PCI passthrough").
  3. Shut the VM down, `qm set <vmid> --hostpciN mapping=<id>,<options>` (pcie, rombar, romfile, x-vga and the
     other options stay as they are), start it, check the device in the guest, refresh the snapshot.
--id sets the mapping ID (one raw device; default: derived from the device name, made unique against the existing
mappings). A mapping that already holds the device on the node is reused (no step 1). A hostpciN that already uses
a mapping needs nothing. In a cluster, the same device found on other online nodes is listed as an optional extra
--map (only if the VM should be able to run there). Exit 0: a plan or nothing to do; 4: a device can't be planned
(unknown address, several devices in one hostpciN, a mediated device, a container); 3: configuration error.
--site NAME: a guest of another site's Proxmox (sites: in homelab.yaml), as pve_guest.py.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hmlib  # noqa: E402
from proxmox_inventory import PVE, PveError  # noqa: E402
from pve_snapshot import label, resolve  # noqa: E402

HOSTPCI = re.compile(r"hostpci(\d+)")
ADDR = re.compile(r"(?:([0-9a-fA-F]{4}):)?([0-9a-fA-F]{2}):([0-9a-fA-F]{2})(?:\.([0-7]))?")
MAPPING_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,63}")   # Proxmox: a configid
ROLE = "HomelabMappingUse"
EXIT_CANT = 4


class PlanError(Exception):
    """A hostpci entry this plan can't convert."""


def parse_options(value: str) -> tuple[str, list[tuple[str, str]]]:
    """'0000:01:00,pcie=1,x-vga=1' → ('0000:01:00', [('pcie', '1'), ('x-vga', '1')]); host= counts as the device."""
    host, opts = "", []
    for i, part in enumerate(str(value or "").split(",")):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip() == "host":
                host = v.strip()
            else:
                opts.append((k.strip(), v.strip()))
        elif i == 0:
            host = part
    return host, opts


def normalize(addr: str) -> tuple[str, str | None]:
    """'01:00' / '0000:01:00.1' → ('0000:01:00', None / '1'): the device address with its domain, and the function."""
    m = ADDR.fullmatch(addr.strip())
    if not m:
        raise PlanError(f"{addr!r} is not a PCI address (0000:01:00 or 0000:01:00.0)")
    dom, bus, dev, fn = m.groups()
    return f"{(dom or '0000').lower()}:{bus.lower()}:{dev.lower()}", fn


def hexid(v) -> str:
    """'0x10de' → '10de' ('' when missing)."""
    s = str(v or "").strip().lower()
    s = s[2:] if s.startswith("0x") else s
    return s if re.fullmatch(r"[0-9a-f]{4}", s) else ""


def ids(d: dict) -> tuple[str, str]:
    """(vendor:device, subsystem vendor:device or '') of a /hardware/pci entry."""
    vid, did = hexid(d.get("vendor")), hexid(d.get("device"))
    svid, sdid = hexid(d.get("subsystem_vendor")), hexid(d.get("subsystem_device"))
    sub = f"{svid}:{sdid}" if svid and sdid and (svid, sdid) != ("0000", "0000") else ""
    return (f"{vid}:{did}" if vid and did else ""), sub


def map_entry(node: str, path: str, d: dict) -> str:
    """One --map value: node=…,path=…,id=…[,subsystem-id=…][,iommugroup=…] (Proxmox's mapping property string)."""
    dev, sub = ids(d)
    parts = [f"node={node}", f"path={path}", f"id={dev}"]
    if sub:
        parts.append(f"subsystem-id={sub}")
    group = d.get("iommugroup")
    if isinstance(group, int) and group >= 0:
        parts.append(f"iommugroup={group}")
    return ",".join(parts)


def parse_map(value: str) -> dict:
    """'node=pve1,path=0000:01:00,id=10de:2204' → {node, path, id, …} (a bare first value is the node)."""
    out = {}
    for i, part in enumerate(str(value or "").split(",")):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
        elif i == 0 and part.strip():
            out["node"] = part.strip()
    return out


def slug(text: str) -> str:
    """A mapping ID from a device name: the part in brackets when there is one ('GA102 [GeForce RTX 3090]')."""
    m = re.search(r"\[([^\]]+)\]", text or "")
    words = re.findall(r"[a-z0-9]+", (m.group(1) if m else text or "").lower())
    s = "-".join(words)[:32].strip("-")
    return s if s and s[0].isalpha() else (f"pci-{s}" if s else "")


def unique(base: str, taken: set[str]) -> str:
    if base not in taken:
        return base
    n = 2
    while f"{base}-{n}" in taken:
        n += 1
    return f"{base}-{n}"


def functions(devices: list[dict], dev_addr: str) -> list[dict]:
    """The functions of one device (0000:01:00 → 0000:01:00.0, .1, …), in order."""
    return sorted((d for d in devices if str(d.get("id") or "").lower().rsplit(".", 1)[0] == dev_addr),
                  key=lambda d: str(d.get("id")))


def describe(d: dict) -> str:
    dev, sub = ids(d)
    name = " ".join(x for x in (d.get("vendor_name"), d.get("device_name")) if x)
    group = d.get("iommugroup")
    return (f"{d.get('id')}  {dev or '?'}" + (f" subsystem {sub}" if sub else "")
            + (f", IOMMU group {group}" if isinstance(group, int) and group >= 0 else ", no IOMMU group")
            + (f"  {name}" if name else ""))


def plan_entry(key: str, value: str, node: str, devices: list[dict], mappings: list[dict], taken: set[str],
               want_id: str | None, others: dict[str, list[dict]]) -> dict:
    """One hostpciN: {key, value, status: mapped | plan, …} or PlanError."""
    host, opts = parse_options(value)
    o = dict(opts)
    if o.get("mapping"):
        return {"key": key, "value": value, "status": "mapped", "mapping": o["mapping"]}
    if not host:
        raise PlanError(f"{key}: {value!r} names no device")
    if ";" in host:
        raise PlanError(f"{key} passes several devices ({host}): a mapping holds one device per node. Split it into "
                        f"one hostpciN per device first (that changes the guest's PCI layout: the user's call)")
    if o.get("mdev"):
        raise PlanError(f"{key} is a mediated device (mdev={o['mdev']}): this plan does not cover mediated devices, "
                        "and tofu_import_plan.py can't import one either")
    dev_addr, fn = normalize(host)
    path = dev_addr if fn is None else f"{dev_addr}.{fn}"
    funcs = functions(devices, dev_addr)
    picked = funcs if fn is None else [d for d in funcs if str(d.get("id")).lower() == path]
    if not picked:
        raise PlanError(f"{key}: no PCI device {path} on node {node} (Proxmox lists "
                        f"{len(devices)} devices there): the card was moved or removed, or the address is mistyped. "
                        "Check `lspci -D` on the node; nothing to map")
    first = picked[0]
    dev_id, sub = ids(first)
    if not dev_id:
        raise PlanError(f"{key}: Proxmox reports no vendor:device ID for {first.get('id')}")
    groups = sorted({d.get("iommugroup") for d in picked if isinstance(d.get("iommugroup"), int)})
    entry = map_entry(node, path, first)
    reuse = next((m["id"] for m in mappings for e in m.get("map") or []
                  if (p := parse_map(e)).get("node") == node and p.get("path", "").lower() == path), None)
    mapping_id = reuse or want_id or unique(slug(first.get("device_name") or "") or f"pci-{dev_id.replace(':', '-')}",
                                             taken)
    if not reuse:
        taken.add(mapping_id)
    extra = []
    for other, devs in sorted(others.items()):
        for d in devs:
            if ids(d) != (dev_id, sub) or (fn is None and not str(d.get("id", "")).endswith(".0")):
                continue
            opath = str(d["id"]).lower() if fn is not None else str(d["id"]).lower().rsplit(".", 1)[0]
            extra.append(map_entry(other, opath, d))
    kept = [(k, v) for k, v in opts if k != "mapping"]
    return {"key": key, "value": value, "status": "plan", "path": path, "all_functions": fn is None,
            "functions": [describe(d) for d in picked], "id": dev_id, "subsystem_id": sub,
            "iommu_groups": [g for g in groups if g >= 0], "map": entry, "mapping": mapping_id,
            "reuse": bool(reuse), "other_nodes": extra,
            "set": ",".join([f"mapping={mapping_id}"] + [f"{k}={v}" for k, v in kept])}


def make_plan(pve: PVE, g: dict, want_id: str | None = None) -> tuple[dict, list[str]]:
    """(plan, problems) for one guest: reads its config, its node's PCI devices, the mappings and other nodes."""
    if g.get("type") != "qemu":
        return {}, [f"{label(g)} is a container: only VMs pass PCI devices through (hostpciN)"]
    conf = pve.get(f"/nodes/{g['node']}/qemu/{g['vmid']}/config") or {}
    keys = sorted((k for k in conf if HOSTPCI.fullmatch(k)), key=lambda k: int(k[7:]))
    plan = {"vmid": g["vmid"], "name": g.get("name") or "", "node": g["node"], "entries": [], "offline_nodes": []}
    if not keys:
        plan["note"] = "the VM passes no PCI device (no hostpciN in its config)"
        return plan, []
    raw = [k for k in keys if not dict(parse_options(conf[k])[1]).get("mapping")]
    if want_id and not MAPPING_ID.fullmatch(want_id):
        return plan, [f"--id {want_id!r}: a mapping ID starts with a letter and has only letters, digits, - and _"]
    if want_id and len(raw) > 1:
        return plan, [f"--id names one mapping, but {label(g)} has {len(raw)} raw devices ({', '.join(raw)}): "
                      "plan without --id (IDs from the device names)"]
    devices, mappings, others = [], [], {}
    if raw:
        devices = pve.get(f"/nodes/{g['node']}/hardware/pci") or []
        try:
            mappings = pve.get("/cluster/mapping/pci") or []
        except PveError as e:   # Mapping.Audit missing (older role): plan without reuse or ID clash checks
            plan["mapping_note"] = f"existing mappings not readable ({e}): check the ID is free in Datacenter → " \
                                   "Resource Mappings"
        for n in pve.get("/nodes") or []:
            name = n.get("node")
            if not name or name == g["node"]:
                continue
            if n.get("status") != "online":
                plan["offline_nodes"].append(name)
                continue
            try:
                others[name] = pve.get(f"/nodes/{name}/hardware/pci") or []
            except PveError:
                plan["offline_nodes"].append(name)
    taken = {str(m.get("id")) for m in mappings if m.get("id")}
    if want_id and want_id in taken:
        return plan, [f"--id {want_id}: a mapping with that ID exists already; pick another"]
    problems = []
    for k in keys:
        try:
            plan["entries"].append(plan_entry(k, str(conf[k]), g["node"], devices, mappings, taken, want_id, others))
        except PlanError as e:
            problems.append(str(e))
    return plan, problems


def render(plan: dict, problems: list[str], token_user: str = "homelab@pve") -> str:
    vmid, node = plan.get("vmid"), plan.get("node")
    lines = [f"PCI mapping plan for VM {vmid} {plan.get('name') or ''} on node {node}:".replace("  ", " "), ""]
    todo = [e for e in plan.get("entries") or [] if e["status"] == "plan"]
    for e in plan.get("entries") or []:
        if e["status"] == "mapped":
            lines.append(f"{e['key']}: {e['value']}  — uses mapping {e['mapping']} already: nothing to do")
            continue
        what = "every function of the device" if e["all_functions"] else "one function"
        lines.append(f"{e['key']}: {e['value']}  — raw ID, {what}:")
        lines += [f"    {f}" for f in e["functions"]]
        if not e["iommu_groups"]:
            lines.append("    no IOMMU group: is IOMMU on (intel_iommu=on / amd_iommu) on the node?")
        lines.append(f"  mapping: {e['mapping']}" + (" (exists, holds this device on the node: reused)" if e["reuse"]
                                                      else " (new; --id to choose another)"))
    for p in problems:
        lines.append(f"problem: {p}")
    if plan.get("mapping_note"):
        lines.append(f"note: {plan['mapping_note']}")
    if plan.get("note"):
        lines.append(f"Nothing to do: {plan['note']}.")
    elif not todo:
        if not problems:
            lines += ["", "Nothing to do: every PCI device of the VM uses a resource mapping."]
    if not todo:
        return "\n".join(lines)
    lines += ["", "Steps — the user runs them as root on a node (shell or Proxmox web console); the skill does not:"]
    n = 1
    new = [e for e in todo if not e["reuse"]]
    if new:
        lines.append(f"{n}. Create the mapping{'s' if len(new) > 1 else ''} (cluster-wide, once):")
        for e in new:
            lines.append(f"     pvesh create /cluster/mapping/pci --id {e['mapping']} --map {e['map']}")
        for e in new:
            for x in e["other_nodes"]:
                lines.append(f"   Same device on another node: add `--map {x}` to {e['mapping']}'s line only if the "
                             "VM should be able to run there (offline migration).")
        if plan.get("offline_nodes"):
            lines.append(f"   Not checked (offline or unreadable): {', '.join(plan['offline_nodes'])}.")
        n += 1
    ids_ = sorted({e["mapping"] for e in todo})
    lines.append(f"{n}. Let the provisioning token use {'them' if len(ids_) > 1 else 'it'} "
                 "(docs/proxmox-tokens.md \"PCI passthrough\"; the role once, skip it when `pveum role list` has it):")
    lines.append(f"     pveum role add {ROLE} -privs \"Mapping.Use\"")
    for m in ids_:
        lines.append(f"     pveum acl modify /mapping/pci/{m} --users {token_user} --roles {ROLE}")
        lines.append(f"     pveum acl modify /mapping/pci/{m} --tokens '{token_user}!rw' --roles {ROLE}")
    lines.append("   (user and token as in docs/proxmox-tokens.md; other names there: use those)")
    n += 1
    lines += [f"{n}. Shut the VM down (`pve_guest.py shutdown {vmid}` with the user's yes, or on the node):",
              f"     qm shutdown {vmid}"]
    n += 1
    lines.append(f"{n}. Switch to the mapping (options stay as they are):")
    for e in todo:
        lines.append(f"     qm set {vmid} --{e['key']} {e['set']}")
    n += 1
    lines += [f"{n}. Start it:", f"     qm start {vmid}"]
    n += 1
    lines += [f"{n}. Check in the guest: `lspci -nnk` lists the device with its driver in use (Windows: Device "
              "Manager); a GPU shows its output.",
              f"{n + 1}. Refresh the snapshot (`proxmox_inventory.py --details`); `tofu_import_plan.py` can then import "
              "the VM."]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["plan"])
    ap.add_argument("guest")
    ap.add_argument("--id", help="the mapping ID (default: from the device name)")
    ap.add_argument("--site", help="the site whose Proxmox holds the guest (default: from the inventory, else the "
                                   "default site)")
    ap.add_argument("--json", action="store_true", help="print the plan as JSON")
    a = ap.parse_args()
    try:
        cfg = hmlib.load_config()
        site = a.site or hmlib.infer_site(cfg, [a.guest], prog="pve_pci_mapping")
        px = hmlib.proxmox_site(cfg, site)
        pve = PVE(hmlib.pick_endpoint(px), hmlib.read_secret(cfg, hmlib.proxmox_token_name(px, "read_only")),
                  hmlib.proxmox_ssl_context(cfg, px))
    except hmlib.ConfigError as e:
        print(f"pve_pci_mapping: {e}", file=sys.stderr)
        return 3
    found, missing = resolve(pve, [a.guest])
    if a.guest in missing:
        hint = hmlib.site_hint(cfg, site)
        print(f"pve_pci_mapping: {missing[a.guest]}" + (f" {hint}" if hint else ""), file=sys.stderr)
        return EXIT_CANT
    plan, problems = make_plan(pve, found[a.guest], a.id)
    if not plan:
        print("pve_pci_mapping: " + "; ".join(problems), file=sys.stderr)
        return EXIT_CANT
    if a.json:
        print(json.dumps({**plan, "problems": problems}, indent=2))
    else:
        print(render(plan, problems, pve.token_id.split("!", 1)[0] or "homelab@pve"))
    return EXIT_CANT if problems else 0


if __name__ == "__main__":
    sys.exit(hmlib.exit_main(main))
