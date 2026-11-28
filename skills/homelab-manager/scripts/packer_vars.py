#!/usr/bin/env python3
"""Write a site's Packer variables file from homelab.yaml (GitHub issue #189).

    packer_vars.py [--site NAME | --all] [--check] [--stdout]

For each Packer build directory of the repo (packer/linux, packer/debian-iso, packer/rocky-iso: every packer/<dir>
with a `variable "site"`) it writes the site's file there: site.pkrvars.hcl in a repo with one site,
site-<name>.pkrvars.hcl (with `site = "<name>"`, so another site's token fails the build) with several. Only the
variables that directory declares are written, and optional ones only when homelab.yaml sets them, so the
directory's and the distro file's defaults apply otherwise.

Values (templates: in homelab.yaml; a site's own under sites[].templates):
  node, storage        templates.node / templates.storage, else the site's proxmox.default_node (or the only node
                       in the snapshot) and that node's default_storage
  iso_storage          templates.iso_storage (ISO builds; their default is `local`)
  build network        templates.build_network: ip (CIDR), gateway, bridge, vlan (ID or network.vlans name), dns.
                       Only the default site uses the top-level one: another site without its own is an error.
  build settings       sshd_hardening, unattended_updates, cpu_type, root_ssh_keys, site_env (site.d hook)
  disk_cache           the template disk's cache mode (ISO builds; none, directsync, writethrough, writeback,
                       unsafe; their default is none). Clone builds keep the base image's disk as it is.
  ISO builds           lvm {disk_gib, root_gib, swap_gib, vg, fs}, mirrors {debian, rocky}, timezone

--all covers every site with a Proxmox except another site without its own sites[].templates block: that site
builds no templates and is skipped with a note (GitHub issue #194); --site NAME still reports what it lacks.
--check compares instead of writing (exit 1 when a file is missing or differs); --stdout prints the files.
The files are gitignored: they hold the build address and keys, and this script makes them again at any time.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hmlib  # noqa: E402

VAR_RE = re.compile(r'^\s*variable\s+"([A-Za-z_][\w-]*)"', re.M)
KEY_RE = re.compile(r"^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp\d+|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) "
                    r"[A-Za-z0-9+/=]+( .*)?$")
ENV_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
CPU_RE = re.compile(r"^[A-Za-z0-9][\w.+-]*$")
FS = ("ext4", "xfs")
DISK_CACHE = ("none", "directsync", "writethrough", "writeback", "unsafe")   # Proxmox's cache modes
MIRROR_RE = re.compile(r"^https?://[^\s/]+(/[^\s]*)?[^/\s]$")
TZ_RE = re.compile(r"^[A-Za-z_]+(/[A-Za-z0-9_+-]+)*$")


def hcl(v) -> str:
    """A Python value as an HCL literal: strings with ${ and %{ escaped, lists of strings, numbers, bools."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, list):
        return "[]" if not v else "[\n" + "".join(f"  {hcl(x)},\n" for x in v) + "]"
    if isinstance(v, dict):  # keys are environment variable names; packer fmt aligns the "="
        width = max((len(k) for k in v), default=0)
        return "{}" if not v else "{\n" + "".join(f"  {k.ljust(width)} = {hcl(x)}\n" for k, x in v.items()) + "}"
    return json.dumps(str(v)).replace("${", "$${").replace("%{", "%%{")


def build_dirs(root: Path) -> list[Path]:
    """packer/<dir>/ whose *.pkr.hcl declare `site`: the repo's build directories."""
    base = root / "packer"
    return sorted(d for d in base.iterdir() if d.is_dir() and "site" in declared(d)) if base.is_dir() else []


def declared(d: Path) -> set[str]:
    return {m.group(1) for f in d.glob("*.pkr.hcl") for m in VAR_RE.finditer(f.read_text(errors="replace"))}


def file_name(cfg: dict, st: dict) -> str:
    return "site.pkrvars.hcl" if len(hmlib.sites(cfg)) < 2 else f"site-{st['name']}.pkrvars.hcl"


def _snapshot_nodes(root: Path, st: dict) -> list[str]:
    try:
        snap = hmlib.site_part(hmlib.proxmox_snapshot_file(root), st) or {}
    except (OSError, ValueError, hmlib.ConfigError):
        return []
    return [n["node"] for n in snap.get("nodes") or [] if isinstance(n, dict) and n.get("node")]


def site_values(cfg: dict, root: Path, name: str | None) -> tuple[dict, list[str]]:
    """({variable: value}, problems) for one site. Problems mean no file is written for it."""
    st = hmlib.site(cfg, name)
    where = "templates" if st["default"] else f"sites[{st['name']}].templates"
    tpl = hmlib.site_config(cfg, st["name"]).get("templates") or {}
    tpl = tpl if isinstance(tpl, dict) else {}
    px = st["proxmox"] or {}
    out, bad = {}, []
    multi = len(hmlib.sites(cfg)) > 1
    if multi:
        out["site"] = st["name"]

    nodes = _snapshot_nodes(root, st)
    node = str(tpl.get("node") or px.get("default_node") or (nodes[0] if len(nodes) == 1 else ""))
    if not node:
        bad.append(f"no build node: set {where}.node (the site's proxmox.default_node is empty"
                   + (f"; the snapshot lists {', '.join(nodes)})" if nodes else ")"))
    elif nodes and node not in nodes:
        bad.append(f"{where}.node {node!r} is not a node of this site's Proxmox ({', '.join(nodes)})")
    out["node"] = node
    try:
        storage = str(tpl.get("storage") or (hmlib.node_storage(px, node)["default_storage"] if node
                                             else px.get("default_storage")) or "")
    except hmlib.ConfigError as e:
        bad.append(str(e))
        storage = ""
    if not storage:
        bad.append(f"no template storage: set {where}.storage or the site's proxmox.default_storage")
    out["storage"] = storage
    if tpl.get("iso_storage"):
        out["iso_storage"] = str(tpl["iso_storage"])

    bn = tpl.get("build_network")
    bn = bn if isinstance(bn, dict) else {}
    if not (bn.get("ip") or bn.get("gateway") or bn.get("bridge")):
        bad.append(f"no build network: set {where}.build_network (ip, gateway, bridge; a free address on this site)"
                   + ("" if st["default"] else " — the top-level templates.build_network is the default site's and "
                      "is not used for another site"))
    else:
        ip, gw, bridge = str(bn.get("ip") or ""), str(bn.get("gateway") or ""), str(bn.get("bridge") or "")
        try:
            iface = ipaddress.ip_interface(ip)
            if "/" not in ip:
                raise ValueError
        except ValueError:
            bad.append(f"{where}.build_network.ip {ip!r} must be an address with its prefix, e.g. 10.0.10.250/24")
            iface = None
        try:
            if iface is not None and ipaddress.ip_address(gw) not in iface.network:
                bad.append(f"{where}.build_network.gateway {gw} is not in {iface.network}")
        except ValueError:
            bad.append(f"{where}.build_network.gateway {gw!r} is not an IP address")
        if not bridge:
            bad.append(f"{where}.build_network.bridge is empty")
        out.update(bridge=bridge, build_ip=ip, build_gateway=gw)
        try:
            vlan = hmlib.resolve_vlan(cfg, bn.get("vlan"), st["name"])
            if vlan is not None and not 1 <= vlan <= 4094:
                raise hmlib.ConfigError(f"VLAN {vlan} is outside 1-4094")
            out["build_vlan"] = vlan or 0
        except hmlib.ConfigError as e:
            bad.append(f"{where}.build_network.vlan: {e}")
        dns = str(bn.get("dns") or "")
        try:
            out["build_dns"] = str(ipaddress.ip_address(dns)) if dns else ""
        except ValueError:
            bad.append(f"{where}.build_network.dns {dns!r} is not an IP address")

    bad += [e for e in hmlib.template_build_errors(cfg) if e.startswith(where + ".")]
    out["sshd_hardening"] = tpl.get("sshd_hardening") is not False
    out["unattended_updates"] = str(tpl.get("unattended_updates") or "distro")
    if tpl.get("cpu_type"):
        if CPU_RE.match(str(tpl["cpu_type"])):
            out["cpu_type"] = str(tpl["cpu_type"])
        else:
            bad.append(f"{where}.cpu_type {tpl['cpu_type']!r} is not a CPU type (x86-64-v2-AES, x86-64-v3, host)")
    if tpl.get("disk_cache"):
        if tpl["disk_cache"] in DISK_CACHE:
            out["disk_cache"] = str(tpl["disk_cache"])
        else:
            bad.append(f"{where}.disk_cache {tpl['disk_cache']!r} must be one of {', '.join(DISK_CACHE)}")
    keys = tpl.get("root_ssh_keys") or []
    if not isinstance(keys, list) or any(not isinstance(k, str) or not KEY_RE.match(k.strip()) for k in keys):
        bad.append(f"{where}.root_ssh_keys must be a list of public keys (ssh-ed25519 AAAA… comment)")
    else:
        out["root_ssh_keys"] = [k.strip() for k in keys]

    env = tpl.get("site_env") or {}
    if not isinstance(env, dict) or any(not ENV_RE.match(str(k)) or isinstance(x, (dict, list)) for k, x in env.items()):
        bad.append(f"{where}.site_env must map variable names (A-Z, 0-9, _) to plain values")
    elif env:
        out["site_env"] = {str(k): hcl(x).strip('"') if isinstance(x, bool) else str(x) for k, x in env.items()}

    lvm = tpl.get("lvm") or {}
    if not isinstance(lvm, dict):
        bad.append(f"{where}.lvm must be a mapping {{disk_gib, root_gib, swap_gib, vg, fs}}")
        lvm = {}
    for key, var in (("disk_gib", "disk_gib"), ("root_gib", "root_lv_mib"), ("swap_gib", "swap_lv_mib")):
        v = lvm.get(key)
        if v in (None, ""):
            continue
        if not isinstance(v, (int, float)) or isinstance(v, bool) or v <= 0 or v * 1024 != int(v * 1024):
            bad.append(f"{where}.lvm.{key} must be a positive number of GiB")
            continue
        out[var] = (int(v) if v == int(v) else v) if var == "disk_gib" else int(v * 1024)   # LVs in MiB
    if "disk_gib" in out and "root_lv_mib" in out:
        need = (out["root_lv_mib"] + out.get("swap_lv_mib", 2048) + 2048) / 1024   # /boot, BIOS boot, headroom
        if out["disk_gib"] < need:
            bad.append(f"{where}.lvm.disk_gib {out['disk_gib']} is too small for root and swap ({need:g} GiB at least)")
    if lvm.get("vg"):
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.+-]{0,62}", str(lvm["vg"])):
            out["vg_name"] = str(lvm["vg"])
        else:
            bad.append(f"{where}.lvm.vg {lvm['vg']!r} is not a volume group name")
    if lvm.get("fs"):
        if lvm["fs"] in FS:
            out["root_fs"] = lvm["fs"]
        else:
            bad.append(f"{where}.lvm.fs must be {' or '.join(FS)}")
    mirrors = tpl.get("mirrors") or {}
    for distro in ("debian", "rocky"):
        m = str((mirrors if isinstance(mirrors, dict) else {}).get(distro) or "")
        if m:
            if MIRROR_RE.match(m):
                out[f"{distro}_mirror"] = m
            else:
                bad.append(f"{where}.mirrors.{distro} {m!r} must be an http(s) URL without a trailing slash")
    if tpl.get("timezone"):
        if TZ_RE.match(str(tpl["timezone"])):
            out["timezone"] = str(tpl["timezone"])
        else:
            bad.append(f"{where}.timezone {tpl['timezone']!r} is not a time zone name like Europe/Prague")
    return out, bad


def builds_templates(st: dict) -> bool:
    """The default site always may; another site only with its own sites[].templates block (GitHub issue #194)."""
    return bool(st["default"] or isinstance(st["settings"].get("templates"), dict))


def render(st: dict, values: dict, wanted: set[str], rel_dir: str) -> str:
    label = f"site {st['name']}" if st["name"] else "the site"
    head = (f"# Generated from homelab.yaml ({label}: proxmox, templates) by packer_vars.py of the homelab-manager "
            f"skill.\n# Don't edit: change homelab.yaml and run packer_vars.py again. Build: {rel_dir} "
            "(references/templates.md).\n")
    # as `packer fmt` lays it out: single-line values aligned, multi-line ones (lists) after them, unaligned
    one = [(k, hcl(v)) for k, v in values.items() if k in wanted and "\n" not in hcl(v)]
    many = [(k, hcl(v)) for k, v in values.items() if k in wanted and "\n" in hcl(v)]
    width = max((len(k) for k, _ in one), default=0)
    lines = [f"{k.ljust(width)} = {v}" for k, v in one] + [f"{k} = {v}" for k, v in many]
    return head + "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--site", help="site name (default: the default site)")
    g.add_argument("--all", action="store_true", help="every site with a Proxmox that builds templates")
    ap.add_argument("--check", action="store_true", help="compare instead of writing")
    ap.add_argument("--stdout", action="store_true", help="print the files instead of writing them")
    a = ap.parse_args(argv)
    try:
        return run(a)
    except hmlib.ConfigError as e:
        print(f"packer_vars: {e}", file=sys.stderr)
        return 2


def run(a) -> int:
    cfg = hmlib.load_config()
    root = Path(cfg["_root"])
    dirs = build_dirs(root)
    if not dirs:
        print("No Packer build directory (packer/<dir> with a variable \"site\"): the templates component is not "
              "set up (init_repo.py --add-components templates).", file=sys.stderr)
        return 2
    targets = ([s["name"] for s in hmlib.sites(cfg) if s["proxmox"]] if a.all else [a.site or None])
    rc = 0
    for name in targets:
        st = hmlib.site(cfg, name)
        title = hmlib.site_title(st) if st["name"] else "default site"
        if a.all and not builds_templates(st):
            print(f"{title}: skipped — no sites[{st['name']}].templates block, so it builds no templates "
                  "(add one to build on this site)", file=sys.stderr)
            continue
        values, bad = site_values(cfg, root, name)
        if bad:
            print(f"{title}: not written —\n" + "\n".join(f"  - {b}" for b in bad), file=sys.stderr)
            rc = 1
            continue
        for d in dirs:
            rel = d.relative_to(root).as_posix()
            f = d / file_name(cfg, st)
            text = render(st, values, declared(d), rel)
            frel = f.relative_to(root).as_posix()
            if a.stdout:
                print(f"# --- {frel}\n{text}")
            elif a.check:
                old = f.read_text(errors="replace") if f.is_file() else None
                if old != text:
                    print(f"{frel}: {'missing' if old is None else 'differs from homelab.yaml'} — run packer_vars.py"
                          + (f" --site {st['name']}" if st["name"] and not st["default"] else ""))
                    rc = 1
                else:
                    print(f"{frel}: current")
            else:
                hmlib.atomic_write(f, text)
                print(f"wrote {frel}")
    return rc


if __name__ == "__main__":
    sys.exit(hmlib.exit_main(main))
