#!/usr/bin/env python3
"""Compare what is running against what Git declares.

    drift_report.py [--env homelab] [--tofu-json FILE] [--no-tofu] [--out discovery/drift.md]
    drift_report.py --stale        # is discovery/drift.md (or OVERVIEW.md) out of date? exit 0 fresh, 1 stale, 2 missing

Sources (all read-only):
  live      discovery/proxmox.json   (proxmox_inventory.py)  and discovery/network.json (nmap_scan.py;
            every site inside, another site's devices listed per site);
            other sites (sites: in homelab.yaml): their part of discovery/proxmox.json, reported per site
  state     `tofu show -json` in tofu/environments/<env>  (run under with_secrets.py for the state backend)
            or a file passed with --tofu-json; another site: its own environment tofu/environments/<site>
  declared  ansible/inventory/managed via `ansible-inventory --list`

Reports: Proxmox guests not managed by OpenTofu, managed resources missing in Proxmox,
attribute drift (a VM's cores and sockets apart, memory, node, status), Ansible hosts that don't exist, which scanned
addresses are Proxmox guests (by config/agent IP, MAC, DNS name), and network devices nobody manages.
An inventory host's other addresses (router/switch secondary IPs, multi-homed NAS or firewall) go in the host
var `hm_extra_ips: [10.0.20.1, …]`: they count as that host's, listed as secondary, not as unmanaged devices.
Interface addresses of audited RouterOS devices (discovery/routeros.json) count as the router's (GitHub issue #106).
RouterOS devices whose configuration differs from routeros/<device>.yaml (discovery/routeros-api.json, written by
`routeros_api.py drift`) are listed with their number of differences (GitHub issue #248).
Public DNS zones whose records differ from dns/<zone>.yaml, or that are delegated to another provider
(discovery/dns.json, written by `dns_api.py drift` and `info`), are listed the same way (GitHub issue #313).
Container addresses from discovery/*containers.json (docker-containers.yml, or a NAS recorded by hand) are
listed as containers, not as unmanaged devices. VMs whose CPU topology doesn't fit their node (larger than one host
socket without NUMA, several sockets on a single-socket node) are listed as information (GitHub #324). Attribute drift inside OpenTofu itself is best seen
with `tofu plan -refresh-only`; this report covers the gaps between the sources.
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cmlib  # noqa: E402
import hmlib  # noqa: E402
import zbxlib  # noqa: E402

VM_TYPES = {"proxmox_virtual_environment_vm": "vm", "proxmox_virtual_environment_container": "lxc"}


def walk_resources(module: dict):
    yield from module.get("resources", [])
    for child in module.get("child_modules", []):
        yield from walk_resources(child)


def tofu_guests(state: dict) -> dict[int, dict]:
    out = {}
    root = (state.get("values") or {}).get("root_module") or {}
    for r in walk_resources(root):
        kind = VM_TYPES.get(r.get("type"))
        if not kind or r.get("mode") != "managed":
            continue
        v = r.get("values") or {}
        vmid = v.get("vm_id") or (int(v["id"]) if str(v.get("id", "")).isdigit() else None)
        cpu = (v.get("cpu") or [{}])[0] if isinstance(v.get("cpu"), list) else (v.get("cpu") or {})
        mem = (v.get("memory") or [{}])[0] if isinstance(v.get("memory"), list) else (v.get("memory") or {})
        init = (v.get("initialization") or [{}])[0] if isinstance(v.get("initialization"), list) else {}
        out[vmid] = {"address": r.get("address"), "type": kind, "name": v.get("name") or init.get("hostname"),
                     "node": v.get("node_name"), "cores": cpu.get("cores"), "sockets": cpu.get("sockets"),
                     "mem_mib": mem.get("dedicated"), "started": v.get("started"), "template": v.get("template")}
    return out


MAC_RE = r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"


def guest_addresses(g: dict) -> tuple[dict[str, str], set[str]]:
    """({ip: source}, {mac}) of a guest from its snapshot: static IPs in its config (LXC `ip=`, VM
    cloud-init `ipconfigN`), addresses it reports (guest agent / LXC interfaces), and NIC MACs."""
    ips, macs = {}, set()
    for k, v in (g.get("config") or {}).items():
        v = str(v)
        if k.startswith(("net", "ipconfig")):
            for ip in re.findall(r"(?<![\w])ip6?=([0-9A-Fa-f.:]+)(?:/\d+)?", v):
                ips.setdefault(ip.lower(), "config")
        if k.startswith("net"):
            macs.update(m.lower() for m in re.findall(MAC_RE, v))
    for a in g.get("ips") or []:
        if a.get("ip"):
            ips.setdefault(str(a["ip"]).lower(), a.get("source") or "agent")
        if a.get("mac"):
            macs.add(str(a["mac"]).lower())
    return ips, macs


def match_guests(guests, net_hosts: dict) -> dict[str, tuple[dict, str]]:
    """{scanned ip: (guest, how)} — by IP (config or reported), then MAC, then DNS name = guest name."""
    by_ip, by_mac, by_name = {}, {}, {}
    for g in guests:
        if g.get("template"):
            continue
        ips, macs = guest_addresses(g)
        for ip, src in ips.items():
            by_ip.setdefault(ip, (g, f"{src} IP"))
        for m in macs:
            by_mac.setdefault(m, g)
        if g.get("name"):
            by_name.setdefault(str(g["name"]).lower(), g)
    out = {}
    for ip, h in net_hosts.items():
        if ip.lower() in by_ip:
            out[ip] = by_ip[ip.lower()]
        elif (h.get("mac") or "").lower() in by_mac:
            out[ip] = (by_mac[h["mac"].lower()], "MAC")
        else:
            for name in h.get("hostnames") or []:
                g = by_name.get(str(name or "").lower().split(".")[0])
                if g:
                    out[ip] = (g, f"DNS name {name}")
                    break
    return out


def load_tofu(args, root: Path, env: str):
    if args.no_tofu:
        return None, "skipped (--no-tofu)"
    if args.tofu_json:
        return json.loads(Path(args.tofu_json).read_text()), args.tofu_json
    d = root / "tofu" / "environments" / env
    if not d.is_dir():
        return None, f"{d.relative_to(root)} does not exist"
    try:
        r = subprocess.run(["tofu", "show", "-json", "-no-color"], cwd=d, capture_output=True, text=True, timeout=300)
    except FileNotFoundError:
        return None, "tofu is not installed"
    except subprocess.TimeoutExpired:
        return None, "`tofu show -json` did not finish in 300 s"
    if r.returncode != 0:
        lines = [l.strip(" ╷│╵") for l in r.stderr.splitlines() if l.strip(" ╷│╵")]
        return None, ("`tofu show -json` failed — run via with_secrets.py so the state backend is reachable"
                      + (f" ({hmlib.clean(lines[0], 160)})" if lines else ""))
    try:
        return json.loads(r.stdout or "{}"), f"tofu show -json ({d.relative_to(root)})"
    except ValueError:
        return None, "`tofu show -json` printed no valid JSON"


def recorded_templates(root: Path) -> set[str] | None:
    """Template names in the first column of docs/templates.md (None: no such file)."""
    f = root / "docs" / "templates.md"
    if not f.is_file():
        return None
    out = set()
    for line in f.read_text(errors="replace").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.lstrip().startswith("|") else []
        if cells and cells[0] and not set(cells[0]) <= set("-: "):
            out.add(cells[0].strip("`").split(" ")[0])
    return out


def template_lines(templates: list[dict], recorded: set[str] | None, prefix: str = "") -> tuple[list[str], int]:
    """Proxmox templates outside OpenTofu: built by Packer on purpose, never import candidates (GitHub issue #184).
    One not in docs/templates.md is a finding: built, but never recorded."""
    if not templates:
        return [], 0
    L = [f"Packer templates ({len(templates)}), built outside OpenTofu by design: "
         + ", ".join(f"{prefix}{g['vmid']} `{g['name']}`" for g in templates) + ".", ""]
    unrecorded = [g for g in templates if recorded is not None and g.get("name") not in recorded]
    if unrecorded:
        L += [f"**Templates not in docs/templates.md ({len(unrecorded)})** — record each build there "
              "(templates.md step 7):", "",
              *[f"- {prefix}{g['vmid']} `{g['name']}` on {g['node']}" for g in unrecorded], ""]
    return L, len(unrecorded)


def _count(v, unset: int | None = 1) -> int | None:
    """A cores/sockets value as a number: unset (None, "") is `unset` (Proxmox's default 1), junk is None."""
    if v is None or str(v).strip() == "":
        return unset
    return int(v) if str(v).strip().isdigit() else None


def cpu_drift(m: dict, g: dict) -> list[str]:
    """CPU differences between a guest's state (m) and its snapshot (g). A VM's `cores` are per socket and the
    snapshot's `cpus` is Proxmox maxcpu, sockets × cores (GitHub #322): with the guest's config in the snapshot,
    cores and sockets are compared one by one (unset = 1), else the state's sockets × cores with cpus. An LXC's
    cores are its CPUs."""
    cores = _count(m.get("cores"), None)
    if not cores:
        return []
    if m.get("type") == "vm":
        sockets = _count(m.get("sockets")) or 1
        conf = g.get("config")
        if isinstance(conf, dict) and conf:
            out = []
            for key, want in (("cores", cores), ("sockets", sockets)):
                have = _count(conf.get(key))
                if have is not None and have != want:
                    out.append(f"{key} {want} → live {have}")
            return out
        total = _count(g.get("cpus"), None)
        want = sockets * cores
        return [f"vCPUs {want} ({sockets} × {cores}) → live {total}"] if total and total != want else []
    total = _count(g.get("cpus"), None)
    return [f"cores {cores} → live {total}"] if total and total != cores else []


def topology_notes(snap: dict, gref=lambda g: str(g["vmid"])) -> list[str]:
    """VMs whose CPU topology doesn't fit their node (GitHub #324, information, not findings): a VM larger than one
    host socket (more vCPUs than its cores, or more memory than its share) on a multi-socket node without NUMA,
    and a VM with several sockets on a single-socket node (after a migration?). Needs the node's sockets and cores
    per socket (a snapshot taken since GitHub #324) and the guest's config (--details)."""
    nodes = {n.get("node"): n for n in snap.get("nodes") or []
             if _count(n.get("sockets"), None) and _count(n.get("cores_per_socket"), None)}
    out = []
    for g in snap.get("guests") or []:
        conf, n = g.get("config"), nodes.get(g.get("node"))
        if g.get("type") != "vm" or g.get("template") or not isinstance(conf, dict) or not conf or not n:
            continue
        sockets, cores = _count(conf.get("sockets")), _count(conf.get("cores"))
        if not sockets or not cores:
            continue
        hs, hc = int(n["sockets"]), int(n["cores_per_socket"])
        mem = re.search(r"\d+", str(conf.get("memory") or ""))
        mem_gib = int(mem.group(0)) / 1024 if mem else float(g.get("mem_gib") or 0)
        share = float(n.get("mem_gib") or 0) / hs
        numa = str(conf.get("numa") or "0").strip() in ("1", "true", "True")
        ref = f"{gref(g)} `{g.get('name')}` on {g.get('node')}"
        if hs > 1 and not numa and (sockets * cores > hc or (share and mem_gib > share)):
            why = " and ".join(x for x in (f"{sockets * cores} vCPUs > {hc} cores" if sockets * cores > hc else "",
                                           f"{mem_gib:g} GiB > {share:.0f} GiB" if share and mem_gib > share else "") if x)
            out.append(f"- {ref}: larger than one of the node's {hs} sockets ({why} per socket) without NUMA — set "
                       f"`numa = true` with sockets × cores split to match the node (references/opentofu.md, \"CPU "
                       "topology\")")
        elif hs == 1 and sockets > 1:
            out.append(f"- {ref}: {sockets} sockets × {cores} cores on a single-socket node (migrated?) — "
                       f"1 × {sockets * cores} gives the same vCPUs")
    return out


def compare_state(px: dict, state: dict, prefix: str = "", recorded: set[str] | None = None) -> tuple[list[str], int]:
    """One site's live guests against its OpenTofu state: (report lines, findings)."""
    live = {g["vmid"]: g for g in px.get("guests", [])}
    managed = tofu_guests(state)
    L, issues = [], 0
    templates = [g for vid, g in live.items() if vid not in managed and g.get("template")]
    unmanaged = [g for vid, g in live.items() if vid not in managed and not g.get("template")]
    missing = [m for vid, m in managed.items() if vid not in live]
    if unmanaged:
        issues += len(unmanaged)
        L += [f"**Not managed by OpenTofu ({len(unmanaged)})** — candidates for `tofu import` (needs approval):", ""]
        L += [f"- {prefix}{g['vmid']} {g['type']} `{g['name']}` on {g['node']} ({g['status']})" for g in unmanaged]
        L.append("")
    tl, n = template_lines(templates, recorded, prefix)
    L += tl
    issues += n
    if missing:
        issues += len(missing)
        L += [f"**In state but missing from Proxmox ({len(missing)})** — deleted outside OpenTofu? A plan would recreate them:", ""]
        L += [f"- {prefix}{vid} `{m['address']}` ({m['type']} {m['name'] or ''})" for vid, m in managed.items() if vid not in live]
        L.append("")
    diffs = []
    for vid, m in managed.items():
        g = live.get(vid)
        if not g:
            continue
        ref = f"{prefix}{vid} `{m['address']}`"
        if m["node"] and g["node"] != m["node"]:
            diffs.append(f"- {ref}: node {m['node']} → live {g['node']} (migrated?)")
        diffs += [f"- {ref}: {d}" for d in cpu_drift(m, g)]
        if m["mem_mib"] and g["mem_gib"] and abs(g["mem_gib"] * 1024 - int(m["mem_mib"])) > 64:
            diffs.append(f"- {ref}: memory {m['mem_mib']} MiB → live {round(g['mem_gib']*1024)} MiB")
        if m["started"] is True and g["status"] != "running":
            diffs.append(f"- {ref}: declared started, live {g['status']}")
    if diffs:
        issues += len(diffs)
        L += [f"**Attribute drift ({len(diffs)})** — confirm with `tofu plan -refresh-only`:", "", *diffs, ""]
    if not (unmanaged or missing or diffs):
        L += ["No differences.", ""]
    return L, issues


STALE_INPUTS = ["homelab.yaml", "ansible/inventory", "discovery/proxmox.json", "discovery/network.json",
                "discovery/containers.json", "discovery/zabbix.json", "zabbix/config.yaml",
                "discovery/routeros-api.json", "discovery/compliance.json", "discovery/dns.json"]


def container_ips(root: Path) -> dict[str, str]:
    """Addresses of containers (docker-containers.yml → discovery/containers.json, and hand-written
    discovery/<name>-containers.json in the same layout, e.g. a NAS): ip → "name (runtime on host)"."""
    out = {}
    for f in sorted((root / "discovery").glob("*containers.json")):
        try:
            data = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        for host, entry in (data.get("hosts") or {}).items():
            for c in (entry or {}).get("containers") or []:
                for ip in c.get("ips") or []:
                    out.setdefault(str(ip), f"`{hmlib.clean(c.get('name'), 80)}` ({c.get('runtime') or 'container'} "
                                            f"on `{hmlib.clean(host, 80)}`)")
    return out


def routeros_config_lines(root: Path) -> tuple[list[str], int]:
    """RouterOS devices whose configuration differs from their routeros/<device>.yaml, as `routeros_api.py drift`
    last found it (discovery/routeros-api.json; no device call): changes made outside the skill, or data not applied
    yet (GitHub issue #248). ([report lines], findings)."""
    f = root / "discovery" / "routeros-api.json"
    try:
        doc = json.loads(f.read_text()) if f.is_file() else {}
    except (OSError, ValueError):
        return ["## RouterOS configuration", "", "`discovery/routeros-api.json` is unreadable: run "
                "`routeros_api.py drift` again.", ""], 0
    devs = {n: d.get("drift") for n, d in ((doc or {}).get("devices") or {}).items()
            if isinstance(d, dict) and isinstance(d.get("drift"), dict)}
    if not devs:
        return [], 0
    rows = []
    for name, d in sorted(devs.items()):
        when = str(d.get("checked_at") or "?")[:16]
        if d.get("error"):
            rows.append(f"- `{name}`: not read on {when} ({hmlib.clean(d['error'], 160)})")
        elif d.get("changes") or d.get("problems"):
            rows.append(f"- `{name}`: {d.get('changes', 0)} difference(s) ({d.get('destructive', 0)} destructive to "
                        f"undo) between `{hmlib.clean(d.get('data_file'), 80)}` and the device, {when}: changed outside "
                        f"the skill, or not applied yet — `routeros_api.py plan {name}` shows them; keep the device's "
                        f"(`export {name} --paths …`) or apply the data")
    L = [f"## RouterOS configuration (`routeros_api.py drift`, {len(devs)} device(s) with data)", ""]
    L += rows or ["Every device matches its `routeros/<device>.yaml`."]
    return L + [""], len(rows)


def dns_lines(root: Path) -> tuple[list[str], int]:
    """Public DNS zones whose records differ from dns/<zone>.yaml, as `dns_api.py drift` last found them, and zones
    `dns_api.py info` found delegated to another provider (discovery/dns.json; no provider call; GitHub issue #313).
    ([report lines], findings)."""
    f = root / "discovery" / "dns.json"
    try:
        doc = json.loads(f.read_text()) if f.is_file() else {}
    except (OSError, ValueError):
        return ["## Public DNS", "", "`discovery/dns.json` is unreadable: run `dns_api.py drift` again.", ""], 0
    zones = {n: z for n, z in ((doc or {}).get("zones") or {}).items() if isinstance(z, dict)}
    if not zones:
        return [], 0
    rows, with_data = [], 0
    for name, z in sorted(zones.items()):
        d, info = z.get("drift"), z.get("info")
        if isinstance(info, dict) and (info.get("delegation") or {}).get("state") == "elsewhere":
            ns = ", ".join(hmlib.clean(x, 60) for x in (info["delegation"].get("ns") or [])[:3])
            rows.append(f"- `{name}`: delegated to another provider ({ns}), not {hmlib.clean(info.get('provider'), 20)}: "
                        "the records there are not served — manage the zone where it is delegated, or fix the delegation")
        if not isinstance(d, dict):
            continue
        with_data += 1
        when = str(d.get("checked_at") or "?")[:16]
        if d.get("error"):
            rows.append(f"- `{name}`: not read on {when} ({hmlib.clean(d['error'], 160)})")
        elif d.get("changes"):
            rows.append(f"- `{name}`: {d.get('changes', 0)} difference(s) ({d.get('destructive', 0)} destructive to undo) "
                        f"between `{hmlib.clean(d.get('data_file'), 80)}` and {hmlib.clean(d.get('provider'), 20)}, "
                        f"{when}: changed at the provider, or not applied yet — `dns_api.py plan {name}` shows them; "
                        f"keep the provider's (`export {name}`) or change the zone")
    L = [f"## Public DNS (`dns_api.py drift`, {with_data} zone(s) with data)", ""]
    L += rows or ["Every zone matches its `dns/<zone>.yaml`."]
    return L + [""], len(rows)


def newest_inputs(root: Path, than: float) -> list[str]:
    """Inputs of the report changed after `than` (an mtime): files, or the newest file under a directory."""
    out = []
    for rel in STALE_INPUTS:
        p = root / rel
        files = (list(root.glob(rel)) if "*" in rel else
                 [f for f in p.rglob("*") if f.is_file()] if p.is_dir() else ([p] if p.is_file() else []))
        if any(f.stat().st_mtime > than for f in files):
            out.append(rel)
    return out


def site_suffix(cfg: dict, ip: str) -> str:
    """' [site offsite]' when a site's `ranges` hold ip."""
    st = hmlib.site_of_address(cfg, ip)
    return f" [site {hmlib.site_title(st)}]" if st else ""


def vlan_suffix(cfg: dict, ip: str) -> str:
    """' [VLAN 20 DMZ]' when network.vlans has a cidr holding ip."""
    label = hmlib.vlan_label(cfg, ip=ip)
    return f" [{label}]" if label else ""


def extra_ips(v: dict) -> list[str]:
    """hm_extra_ips host var: addresses besides ansible_host (CIDR suffixes allowed)."""
    raw = v.get("hm_extra_ips") or []
    out = []
    for x in raw if isinstance(raw, list) else str(raw).replace(",", " ").split():
        try:
            out.append(str(ipaddress.ip_interface(str(x).strip()).ip))
        except ValueError:
            continue
    return out


def storage_findings(px: dict, snap: dict) -> list[str] | None:
    """Configured storage (default/lxc/image, per node with proxmox.nodes) missing on a node or lacking the
    content it is used for (GitHub issue #54). None: nothing configured or nothing to compare with."""
    where = px.get("_where") or "proxmox"
    try:
        per_node = hmlib.node_storages(px)
    except hmlib.ConfigError as e:
        return [f"- {e}"]
    if not (px.get("default_storage") or per_node) or not snap.get("storage"):
        return None
    store = {(s.get("node"), s.get("storage")): s for s in snap["storage"]}
    names = ([n["node"] for n in snap.get("nodes") or [] if n.get("status") in (None, "online")]
             or sorted({s.get("node") for s in snap["storage"] if s.get("node")}))
    found = [f"- `{where}.nodes.{n}`: no such node in the snapshot." for n in per_node if n not in names
             and n not in {x.get("node") for x in snap.get("nodes") or []}]
    for node in names:
        use, missing = hmlib.node_storage(px, node), set()
        for key, need, label in hmlib.STORAGE_ROLES:
            name = use[key]
            s = store.get((node, name))
            if not name:
                continue
            if s is None:
                if name not in missing:
                    missing.add(name)
                    found.append(f"- {node}: {key} `{name}` ({label}) is not on this node"
                                 + ("." if node in per_node else f" — set `{where}.nodes.{node}` to its own storage."))
            elif need and s.get("content") is not None and need not in str(s["content"]).split(","):
                found.append(f"- {node}: {key} `{name}` ({label}) doesn't take `{need}` content "
                             f"({s['content'] or 'none'}).")
    return found


NO_FILES = {"zfspool", "zfs", "lvm", "lvmthin", "rbd", "iscsi", "iscsidirect"}   # block storage: no import/iso files


def _hcl_obj(text: str):
    """An HCL object literal `{…}` as {name: value}: nested objects as dicts, quoted strings unquoted, anything
    else as its raw text. Attributes end at a newline or a comma (`{ a = 1, b = "x" }`)."""
    import tofu_import_plan as tip
    masked = tip.mask(text)
    if masked[:1] != "{":
        return None
    depth, a, b = 0, list(text), list(masked)
    for i, c in enumerate(masked):    # commas between attributes become newlines (same length: spans stay valid)
        depth += (c in "{[(") - (c in "}])")
        if c == "," and depth == 1:
            a[i] = b[i] = "\n"
    text, masked = "".join(a), "".join(b)
    out = {}
    for k, vs, ve in tip.assignments(text, masked, 1, tip.closing(masked, 0)):
        v = text[vs:ve].strip()
        out[k] = _hcl_obj(v) if v.startswith("{") else v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v
    return out


def base_image_storage(tfvars_text: str) -> list[tuple[str, str, str, str]]:
    """[(base image, node, storage, content type)] where each base_images entry of an environment downloads its
    file: the module's choice (node_datastores[node].image_datastore, defaults.image_datastore, the node's or the
    default datastore). Node '' = defaults.node unset."""
    import tofu_import_plan as tip
    _, blocks = tip.top(tfvars_text)
    val = lambda k: _hcl_obj(tfvars_text[slice(*blocks[k])]) if k in blocks else None
    obj = lambda v: v if isinstance(v, dict) else {}
    s = lambda v: v if isinstance(v, str) else ""
    d = obj(val("defaults"))
    out = []
    for name, e in obj(val("base_images")).items():
        e = obj(e)
        node = s(e.get("node")) or s(d.get("node"))
        nd = obj(obj(d.get("node_datastores")).get(node))
        store = next((v for v in (s(nd.get("image_datastore")), s(d.get("image_datastore")),
                                  s(nd.get("datastore")), s(d.get("datastore"))) if v), "")
        out.append((name, node, store, s(e.get("content_type")) or "import"))
    return out


VM_DISK_DEFAULT_GIB = 20   # vms disk_gib default in the template's variables.tf


def template_disk_findings(env_dir: Path, snap: dict) -> list[str]:
    """vms entries whose disk is smaller than their template's: Proxmox can't shrink a cloned disk, so the apply
    fails (an ISO-built template's disk is often bigger than the default, GitHub issue #186)."""
    import tofu_import_plan as tip
    f = env_dir / "homelab.auto.tfvars"
    if not f.is_file():
        return []
    text = f.read_text(errors="replace")
    _, blocks = tip.top(text)
    vms = _hcl_obj(text[slice(*blocks["vms"])]) if "vms" in blocks else None
    tpl = {g["vmid"]: g for g in snap.get("guests") or [] if g.get("template") and g.get("disk_gib")}
    found = []
    for name, e in (vms or {}).items():
        e = e if isinstance(e, dict) else {}
        try:
            t = tpl.get(int(str(e.get("template_vm_id") or "")))
            disk = float(str(e.get("disk_gib") or VM_DISK_DEFAULT_GIB))
        except ValueError:
            continue
        if t and disk < float(t["disk_gib"]) - 0.01:
            found.append(f"- vms `{name}`: disk_gib {disk:g} is smaller than its template {t['vmid']} `{t['name']}` "
                         f"({float(t['disk_gib']):g} GiB) — Proxmox can't shrink the clone's disk, so the apply fails. "
                         f"Set disk_gib to at least {float(t['disk_gib']):g}.")
    return found


def image_storage_findings(env_dir: Path, snap: dict) -> list[str]:
    """Base images whose storage is missing on the node or can't hold the download (GitHub issue #183): Proxmox
    accepts the plan and fails only at apply."""
    f = env_dir / "homelab.auto.tfvars"
    if not f.is_file() or not snap.get("storage"):
        return []
    store = {(s.get("node"), s.get("storage")): s for s in snap["storage"]}
    found, seen = [], set()
    for name, node, st, need in base_image_storage(f.read_text(errors="replace")):
        if not node or not st or (node, st, need) in seen:
            continue
        seen.add((node, st, need))
        s = store.get((node, st))
        fit = sorted(x.get("storage") for x in snap["storage"] if x.get("node") == node
                     and need in str(x.get("content") or "").split(","))
        alt = f" ({', '.join(f'`{x}`' for x in fit)} on {node} takes it)" if fit else \
              f" (none on {node} does: adding `{need}` to a dir/NFS/CIFS storage is a storage change for the user's yes)"
        if s is None:
            found.append(f"- base image `{name}`: storage `{st}` is not on {node}.")
        elif need not in str(s.get("content") or "").split(","):
            how = (f"a {s.get('type')} storage can't hold `{need}` files — set defaults.image_datastore to a "
                   f"dir/NFS/CIFS storage that takes it" if s.get("type") in NO_FILES
                   else f"it doesn't take `{need}` content ({s.get('content') or 'none'}) — add it, or set "
                        "defaults.image_datastore to a storage that takes it")
            found.append(f"- base image `{name}` downloads to `{st}` on {node}: {how}{alt}. The plan passes, "
                         "the apply fails.")
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--env")
    ap.add_argument("--tofu-json")
    ap.add_argument("--no-tofu", action="store_true")
    ap.add_argument("--out", help="write here instead of discovery/drift.md; - only prints it")
    ap.add_argument("--stale", action="store_true", help="only check whether drift.md is older than its inputs")
    a = ap.parse_args()
    try:
        cfg = hmlib.load_config()
    except hmlib.ConfigError as e:
        print(f"drift_report: {e}", file=sys.stderr)
        return 3
    root = Path(cfg["_root"])
    env = a.env or hmlib.get(cfg, "opentofu.environment", "homelab")
    if a.stale:
        report = Path(a.out) if a.out else root / "discovery" / "drift.md"
        if not report.is_file():
            print(f"stale: {report.relative_to(root)} missing — run drift_report.py")
            return 1   # missing or stale: regenerate either way (GitHub #156)
        newer = newest_inputs(root, report.stat().st_mtime)
        print(f"stale: changed since the report: {', '.join(newer)} — regenerate it before using it" if newer
              else "fresh: no input changed since the report")
        overview_stale = False
        if (root / "OVERVIEW.md").is_file():   # GitHub issue #89: the overview page too, when the repo has one
            import overview
            managed, note = hmlib.load_ansible(root)
            overview_stale = (root / "OVERVIEW.md").read_text() != overview.render(cfg, managed, note)
            if overview_stale:
                print("stale: OVERVIEW.md differs from the repository data — run overview.py (after drift_report.py)")
        return 1 if newer or overview_stale else 0

    use_px = bool(hmlib.get(cfg, "components.proxmox", True))   # off: no Proxmox or OpenTofu sources (GitHub #123)
    try:
        all_sites = hmlib.sites(cfg)
        snaps = hmlib.proxmox_snapshots(cfg) if use_px else []
        nets = hmlib.network_snapshots(cfg)   # per site, from network.json (GitHub #72, #75)
        ignores = {st["name"]: hmlib.site_entries(cfg, "discovery.ignore_unmanaged", st["name"]) for st in all_sites}
        known_devices = hmlib.known_devices(cfg)
    except hmlib.ConfigError as e:
        print(f"drift_report: {e}", file=sys.stderr)
        return 3
    multi = len(all_sites) > 1
    for st, p in snaps:
        for g in p.get("guests") or []:
            g["_site"] = st["name"]
    px = next((p for st, p in snaps if st["default"]), None)
    others = [(st, p) for st, p in snaps if not st["default"]]
    all_guests = [g for _, p in snaps for g in p.get("guests") or []]
    gref = (lambda g: f"{g['_site']}/{g['vmid']}") if multi else (lambda g: str(g["vmid"]))
    in_site = (lambda st: f" — site {hmlib.site_title(st)}") if multi else (lambda st: "")
    net = None
    for _, db in nets:   # every site's scan in one view for matching guests and inventory hosts
        net = net or {"hosts": {}, "updated_at": db.get("updated_at")}
        for ip, h in (db.get("hosts") or {}).items():
            net["hosts"].setdefault(ip, h)
    states = {}   # site name → (state or None, why / source); each site is compared with its own environment
    for st in all_sites if use_px else []:
        if st["default"]:
            states[st["name"]] = load_tofu(a, root, env)
        else:
            states[st["name"]] = load_tofu(argparse.Namespace(no_tofu=a.no_tofu, tofu_json=None), root,
                                           hmlib.tofu_env(cfg, st["name"]))
            if not (root / "tofu" / "environments" / hmlib.tofu_env(cfg, st["name"])).is_dir() and not a.no_tofu:
                states[st["name"]] = (None, f"no OpenTofu environment (init_repo.py --add-site {st['name']})")
    ans, ans_src = hmlib.load_ansible(root)

    L = [f"# Drift report — {dt.datetime.now().strftime('%Y-%m-%d %H:%M')}", "",
         "| Source | Status |", "|---|---|",
         *([f"| Proxmox snapshot{in_site(all_sites[0])} | {px['collected_at'] if px else 'missing — run proxmox_inventory.py'} |",
            *[f"| Proxmox snapshot{in_site(st)} | " + (next((p['collected_at'] for x, p in others if x["name"] == st["name"]), None)
              or f"missing — run proxmox_inventory.py --site {st['name']}") + " |"
              for st in all_sites[1:] if st["proxmox"] and st["proxmox"].get("endpoint")]]
           if use_px else ["| Proxmox / OpenTofu | not used (components.proxmox: false) |"]),
         *([f"| Network scan{in_site(st) if len(nets) > 1 else ''} | {db.get('updated_at')} |" for st, db in nets]
           or ["| Network scan | missing — run nmap_scan.py |"]),
         *[f"| OpenTofu state{in_site(st)} | {msg if state is not None else 'unavailable: ' + msg} |"
           for st in all_sites if use_px for state, msg in [states[st["name"]]]
           if st["default"] or (st["proxmox"] and st["proxmox"].get("endpoint"))],
         f"| Ansible inventory | {ans_src} ({len(ans)} hosts) |", ""]
    issues = 0
    recorded = recorded_templates(root)

    for st, p in snaps:
        state, _ = states[st["name"]]
        if state is not None:
            lines, n = compare_state(p, state, f"{st['name']}/" if multi else "", recorded)
            L += [f"## Proxmox ↔ OpenTofu{in_site(st)}", "", *lines]
            issues += n
            continue
        # No state: fall back to the `tofu` tag every module sets. Weaker than state (a tag can be hand-edited),
        # but still shows guests nobody manages.
        untagged = [g for g in p.get("guests") or [] if "tofu" not in str(g.get("tags") or "").replace(",", ";").split(";")
                    and not g.get("template")]  # Packer-built templates are untagged by design
        L += [f"## Proxmox ↔ OpenTofu{in_site(st)} (by `tofu` tag — state unavailable)", ""]
        if untagged:
            issues += len(untagged)
            L += [f"**No `tofu` tag ({len(untagged)})** — probably not managed by OpenTofu; confirm with state when reachable:", ""]
            L += [f"- {gref(g)} {g['type']} `{g['name']}` on {g['node']} ({g['status']}{', template' if g['template'] else ''})"
                  for g in untagged]
        else:
            L.append("Every guest carries the `tofu` tag.")
        L.append("")
        tl, n = template_lines([g for g in p.get("guests") or [] if g.get("template")
                                and "tofu" not in str(g.get("tags") or "").replace(",", ";").split(";")],
                               recorded, f"{st['name']}/" if multi else "")
        L += tl
        issues += n

    for st, p in snaps:
        L += [f"## Backups{in_site(st)}", ""]
        found = []
        if not [x for x in p.get("storage", []) if "backup" in str(x.get("content") or "").split(",")]:
            found.append("- No storage accepts `backup` content — vzdump has nowhere to write.")
        jobs = p.get("backup_jobs")
        if jobs is None:
            L.append("Backup jobs not collected (older snapshot or token can't read /cluster/backup).")
        else:
            active = [j for j in jobs if j.get("enabled")]
            if not active:
                found.append("- No enabled scheduled backup job.")
            else:
                # vmid/exclude: lists since 0.17.0; older snapshots hold strings that may end in "…" (cut
                # at 200 characters, GitHub issue #41): unknown, so warn instead of reporting false gaps.
                unknown = [j.get("id") or "?" for j in active
                           if hmlib.id_list(j.get("vmid")) is None or hmlib.id_list(j.get("exclude")) is None]
                if unknown:
                    found.append(f"- Can't read the guest list of job(s) {', '.join(f'`{x}`' for x in unknown)} "
                                 "(cut off in an older snapshot): run proxmox_inventory.py again.")
                else:
                    ids = {i for j in active if not j.get("all") for i in hmlib.id_list(j.get("vmid"))}
                    pools = {j["pool"] for j in active if j.get("pool")}
                    for g in p.get("guests") or []:
                        if g.get("template"):
                            continue
                        by_all = any(j.get("all") and g["vmid"] not in hmlib.id_list(j.get("exclude")) for j in active)
                        if not (by_all or g["vmid"] in ids or (g.get("pool") and g["pool"] in pools)):
                            found.append(f"- {gref(g)} `{g['name']}` is in no backup job.")

        if found:
            issues += len(found)
            L += found
            if any(f.endswith("is in no backup job.") for f in found):
                L += ["", "To add them to a job: references/proxmox.md, \"Backup jobs\"."]
        elif jobs is not None:
            L.append("Every guest is in an enabled backup job.")
        L.append("")

    for st, p in snaps:
        found = storage_findings(st["proxmox"] or {}, p)
        env_dir = root / "tofu" / "environments" / hmlib.tofu_env(cfg, st["name"])
        img = image_storage_findings(env_dir, p) + template_disk_findings(env_dir, p)
        if found is None and not img:
            continue
        found = (found or []) + img
        L += [f"## Storage{in_site(st)}", ""]
        if found:
            issues += len(found)
            L += [*found, "", "Storage per node: references/proxmox.md, \"Storage per node\"."]
        else:
            L.append("Each node has the configured storage, with the content it needs.")
        L.append("")

    for st, p in snaps:   # GitHub #324: information only, not counted as findings
        notes = topology_notes(p, gref)
        if notes:
            L += [f"## VM CPU topology{in_site(st)} (information)", "", *notes, ""]

    if ans:
        L += ["## Ansible inventory", ""]
        live_names = {(g["name"] or "").lower() for g in all_guests}
        guest_ips = {ip for g in all_guests for ip in guest_addresses(g)[0]}
        net_ips = set((net or {}).get("hosts", {}).keys())
        ghosts = []
        for h, v in ans.items():
            ip = v.get("ansible_host")
            in_px = h.lower().split(".")[0] in live_names or (ip or "").lower() in guest_ips
            in_net = bool(({ip} | set(extra_ips(v))) & net_ips) if ip else bool(set(extra_ips(v)) & net_ips)
            if (snaps or not use_px) and net and not in_px and not in_net:
                ghosts.append(f"- `{h}` ({ip or 'no ansible_host'}) — "
                              + ("not a Proxmox guest and not seen on the network" if use_px else "not seen on the network"))
        known_sites = {st["name"] for st in all_sites if st["name"]}
        site_problems = []
        for h, v in sorted(ans.items()):
            hs = hmlib.host_sites(v.get("_groups_all") or v.get("groups"))
            if len(hs) > 1:
                site_problems.append(f"- `{h}` is in several site groups ({', '.join('site_' + x for x in hs)}): keep one")
            site_problems += [f"- `{h}` is in `site_{x}`, but homelab.yaml has no site {x!r}" for x in hs
                              if x not in known_sites]
        if site_problems:
            issues += len(site_problems)
            L += [f"**Site groups ({len(site_problems)})**:", "", *site_problems, ""]
        ambiguous = hmlib.site_ambiguities(cfg, {h: v.get("_groups_all") or v.get("groups") or []
                                                 for h, v in ans.items()})
        if ambiguous:   # two or more sites: what "no site" leaves open (GitHub issue #63)
            issues += len(ambiguous)
            L += [f"**Site ambiguity ({len(ambiguous)})**:", "", *[f"- {x}" for x in ambiguous], ""]
        if ghosts:
            issues += len(ghosts)
            L += [f"**Inventory hosts not found anywhere ({len(ghosts)})**:", "", *ghosts, ""]
        else:
            L += ["All inventory hosts accounted for." if ((snaps or not use_px) and net)
                  else "Needs both snapshots to check." if use_px else "Needs a network scan to check.", ""]

    matched = match_guests(all_guests, net["hosts"]) if (snaps and net) else {}
    if snaps and net:
        L += ["## Proxmox guests ↔ network", ""]
        if matched:
            L += [f"{len(matched)} scanned address(es) belong to Proxmox guests:", ""]
            L += [f"- {ip} → {gref(g)} {g['type']} `{g['name']}` ({how})" + vlan_suffix(cfg, ip)
                  for ip, (g, how) in sorted(matched.items(), key=lambda x: ipaddress.ip_address(x[0]))]
        else:
            L.append("No scanned address matched a guest.")
        if not any(g.get("config") for g in all_guests):
            L += ["", "Snapshot has no guest configs: run `proxmox_inventory.py --details` to match by IP and MAC."]
        for st, p in snaps:
            agent = (p.get("guest_ip_sources") or {}).get("agent", "")
            if agent.startswith("forbidden"):
                L += ["", f"VM IPs from the guest agent were not read{in_site(st)} — {agent}."]
        seen = {(g["_site"], g["vmid"]) for g, _ in matched.values()}
        silent = [g for g in all_guests if g.get("status") == "running" and not g.get("template")
                  and (g["_site"], g["vmid"]) not in seen]
        if silent:
            L += ["", f"Running guests not matched to any scanned address ({len(silent)}) — outside the scanned "
                  "ranges, firewalled, or no IP known:", ""]
            L += [f"- {gref(g)} {g['type']} `{g['name']}`" for g in silent]
        L.append("")

    if net:
        default_name = all_sites[0]["name"]
        own_files = {st["name"] for st, _ in nets}
        # what a site's network file is checked against: that site's inventory hosts, guests and nodes, and on the
        # default site's file also those of sites without a file of their own (scanned without --site)
        belongs = lambda x, st: not multi or x == st["name"] or (st["default"] and x not in own_files)
        host_site = lambda v: (hmlib.host_sites(v.get("_groups_all") or v.get("groups")) or [default_name])[0]
        secondary = {ip: h for h, v in ans.items() for ip in extra_ips(v)}
        router_ips = hmlib.routeros_addresses(cfg, ans)   # audited RouterOS interface addresses (GitHub issue #106)
        containers = container_ips(root)
        per_site = len(nets) > 1
        for st, db in nets:
            hosts_here = db.get("hosts") or {}
            here = [v for v in ans.values() if belongs(host_site(v), st)]
            known_ips = {v.get("ansible_host") for v in here if v.get("ansible_host")}
            known_ips |= {ip for v in here for ip in extra_ips(v)}
            known_ips |= {ip for ip, (g, _) in matched.items() if belongs(g.get("_site", default_name), st)}
            for sp, p in snaps:
                if belongs(sp["name"], st):
                    for node_nets in (p.get("networks") or {}).values():
                        for n in node_nets:
                            if n.get("cidr"):
                                known_ips.add(str(ipaddress.ip_interface(n["cidr"]).ip))
            known_ips |= set(containers)
            known_ips |= {e["ip"] for e in router_ips if belongs(e["site"], st)}   # GitHub issue #106
            ignored = lambda ip: hmlib.ignored_address(cfg, ip, st["name"])
            named = [e for e in known_devices if belongs(e["site"], st)]   # GitHub issue #100
            by_mac = {e["mac"]: e for e in named if e["mac"]}
            mac_of = lambda h: str(h.get("mac") or "").lower()
            unknown = [(ip, h) for ip, h in hosts_here.items()
                       if ip not in known_ips and not ignored(ip) and mac_of(h) not in by_mac]
            scanner = hmlib.scanner_addresses(hosts_here)   # this Mac's own addresses (GitHub issue #250)
            gone = sorted((ip, h) for ip, h in unknown if h.get("missing_since"))   # GitHub issue #127
            mine = sorted((ip for ip, h in unknown if ip in scanner and not h.get("missing_since")),
                          key=lambda x: (ipaddress.ip_address(x).version, ipaddress.ip_address(x)))
            unknown = [(ip, h) for ip, h in unknown if not h.get("missing_since") and ip not in scanner]
            L += [f"## Network devices not in managed inventory{in_site(st) if per_site else ''}", ""]
            if unknown:
                L += [f"{len(unknown)} device(s) — add to inventory, or list in `discovery.ignore_unmanaged`"
                      + f" (`{{ip: …, name: …, mac: …{', site: ' + st['name'] if multi else ''}}}`; "
                        "`routeros_audit.py --leases` proposes names)"
                      + (" (Proxmox guests are listed above, not here)" if matched else "") + ":", ""]
                L += [f"- {ip} {(h.get('hostnames') or [''])[0]} — {h.get('device_type_guess')} {h.get('vendor') or ''}".rstrip()
                      + vlan_suffix(cfg, ip) + (site_suffix(cfg, ip) if multi and st["default"] else "")
                      + (" — **management controller (BMC)**: keep it off user networks" if
                         "bmc" in str(h.get("device_type_guess") or "").split("/") else "")
                      for ip, h in sorted(unknown)]
            else:
                L.append("None.")
            L.append("")
            if mine:
                L += [f"This Mac (scanner), its own addresses ({len(mine)}):", ""]
                L += [f"- {ip} — {scanner[ip]}" + vlan_suffix(cfg, ip) for ip in mine]
                L.append("")
            if gone:
                L += [f"Not answering since the last ping sweep ({len(gone)}) — gone, or moved to another address; "
                      "`nmap_scan.py --forget-missing DAYS` drops them:", ""]
                L += [f"- {ip} {(h.get('hostnames') or [''])[0]} — missing since {str(h['missing_since'])[:10]}, "
                      f"last seen {str(h.get('last_seen') or '?')[:10]}".replace("  ", " ")
                      + (f" — {scanner[ip]}" if ip in scanner else "") for ip, h in gone]
                L.append("")
            seen_named = []
            for e in named:
                at = [ip for ip, h in hosts_here.items() if ip == e["ip"] or (e["mac"] and mac_of(h) == e["mac"])]
                if at:
                    moved = [ip for ip in at if ip != e["ip"]]
                    seen_named.append((e["ip"], f"- {e['ip']} {e['name']}" + (f" ({e['mac']})" if e["mac"] else "")
                                       + (f" — seen at {', '.join(sorted(moved))}" if moved else "")))
            if seen_named:
                L += [f"Known unmanaged devices (`discovery.ignore_unmanaged`, {len(seen_named)} seen):", ""]
                L += [row for _, row in sorted(seen_named, key=lambda x: ipaddress.ip_address(x[0].split("/")[0]))]
                L.append("")
        seen_secondary = sorted((ip for ip in secondary if ip in net["hosts"]), key=ipaddress.ip_address)
        if seen_secondary:
            L += [f"Secondary addresses of inventory hosts (`hm_extra_ips`, {len(seen_secondary)}):", ""]
            L += [f"- {ip} → `{secondary[ip]}` (secondary)" for ip in seen_secondary]
            L.append("")
        inventory_ips = {v.get("ansible_host") for v in ans.values()} | set(matched) | set(secondary)
        seen_routers = sorted({e["ip"]: e["name"] for e in router_ips
                               if e["ip"] in net["hosts"] and e["ip"] not in inventory_ips}.items(),
                              key=lambda x: ipaddress.ip_address(x[0]))
        if seen_routers:
            L += [f"RouterOS interface addresses (`discovery/routeros.json`, {len(seen_routers)}):", ""]
            L += [f"- {ip} → `{name}`" + vlan_suffix(cfg, ip) for ip, name in seen_routers]
            L.append("")
        inventory_ips |= {ip for ip, _ in seen_routers}
        seen_containers = sorted((ip for ip in containers if ip in net["hosts"] and ip not in inventory_ips),
                                 key=ipaddress.ip_address)
        if seen_containers:
            L += [f"Container addresses (`discovery/*containers.json`, {len(seen_containers)}):", ""]
            L += [f"- {ip} → {containers[ip]}" + vlan_suffix(cfg, ip) for ip in seen_containers]
            L.append("")

    ros_lines, ros_issues = routeros_config_lines(root)   # GitHub issue #248: from discovery/routeros-api.json
    L += ros_lines
    issues += ros_issues
    dns_l, dns_issues = dns_lines(root)   # GitHub issue #313: from discovery/dns.json
    L += dns_l
    issues += dns_issues

    zdoc = zbxlib.load_discovery(root)
    if zdoc and cfg.get("zabbix"):   # GitHub issue #168: from discovery/zabbix.json, no Zabbix call
        try:
            zconf = zbxlib.load_yaml(root / "zabbix" / "config.yaml") or {}
        except hmlib.ConfigError:
            zconf = {}
        gaps = zbxlib.monitoring_gaps(zdoc, zconf.get("hosts") or {}, set(ans or {}),
                                      int(hmlib.get(cfg, "zabbix.decommission_days") or 30))
        L += ["## Monitoring (Zabbix)", "",
              f"`discovery/zabbix.json` from {zdoc.get('collected_at', '?')}: {zdoc['counts']['managed']} managed "
              f"host(s), {len(zdoc.get('problems') or [])} open problem(s) (`zabbix_api.py problems`).", ""]
        for title, rows in gaps:
            issues += len(rows)
            L += [f"**{title} ({len(rows)})**:", "", *[f"- {r}" for r in rows], ""]
        if not gaps:
            L += ["Every inventory host is monitored, and every managed Zabbix host is in the inventory.", ""]

    comp = cmlib.load_compliance(root)
    if comp.get("hosts"):   # GitHub issue #249: from discovery/compliance.json (config_plan.py), no Ansible run
        cs = cmlib.summary(comp)
        off = cs["hosts"] - cs["status"]["compliant"]
        issues += off
        L += ["## Configuration (compliance)", "", *([f"**Hosts not compliant ({off})**:", ""] if off else []),
              *cmlib.report_lines(comp)]

    if snaps:  # VLAN/IP per guest NIC is checked there (GitHub issue #62)
        L += ["Guest NICs (VLAN, addresses, subnet and ansible_host checks): `discovery/guest-map.md`"
              + ("" if (root / "discovery" / "guest-map.md").exists() else " — run guest_map.py"), ""]
    L.append(f"**Total findings: {issues}** (unmanaged network devices listed separately)")
    text = "\n".join(L) + "\n"
    if a.out != "-":   # `--out -` only prints it, like overview.py and guest_map.py
        out = Path(a.out) if a.out else root / "discovery" / "drift.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        hmlib.atomic_write(out, text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
