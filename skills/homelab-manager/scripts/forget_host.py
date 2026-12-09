#!/usr/bin/env python3
"""Forget a guest or device that no longer exists (GitHub issue #240).

    forget_host.py NAME|IP ... [--dry-run] [--site NAME]

Run it after a guest is destroyed (OpenTofu apply, inventory regenerated). It drops the given hosts from the
local discovery data:
  - discovery/network.json: the records of the given addresses, and of addresses whose scanned host names name a
    given host (every site, or only --site);
  - discovery/security.json, updates.json, containers.json, qnap-containers.json and compliance.json: the given
    inventory names under `hosts` (GitHub issue #325).
Each file keeps its JSON layout (indent, sorted keys, \\u escapes), so the diff shows only the removed records.
It changes nothing else: files that still name the host (host_vars, hosts.yml, tofu tfvars, zabbix/config.yaml,
docs, OVERVIEW.md, and the JSON files in discovery/ that keep a device until it is removed by hand: bmc.json,
opnsense.json, routeros*.json, synology/truenas*.json, pve-patch.json, …) are listed for a decision with the user, and so
are the public DNS records and the firewalls' HAProxy rules and ACME names that still name it (`dns_api.py forget` lists the same and edits the DNS data; GitHub
issue #313). --dry-run only lists.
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

# where a forgotten host's name may still appear (listed, never changed)
REFERENCE_PATHS = ["ansible/inventory", "tofu/environments", "zabbix", "docs", "OVERVIEW.md", "packer"]
REFERENCE_SUFFIXES = {".yml", ".yaml", ".tf", ".tfvars", ".md", ".json", ".hcl", ".ini", ""}
# discovery files whose `hosts` lose the forgotten inventory names (GitHub issue #325)
NAMED_FILES = ["security.json", "updates.json", "containers.json", "qnap-containers.json", "compliance.json"]
# discovery files left out of the "still named" scan: cleaned here (network.json, NAMED_FILES), their DNS part
# reported by dns_lines (dns.json), or rewritten whole by their next run, which drops the host anyway
# (proxmox_inventory.py, zabbix_api.py discover / audit, cm_migrate.py rudder read, unifi-info.yml's site part)
NOT_SCANNED = {"network.json", "dns.json", "proxmox.json", "zabbix.json", "zabbix-audit.json", "rudder.json",
               "unifi.json", *NAMED_FILES}


def is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def layout(text: str) -> dict:
    """json.dumps arguments that reproduce how a file was written: its indent, sorted keys, a final newline."""
    m = re.search(r"\n( +)\S", text)
    return {"indent": len(m.group(1)) if m else 2, "newline": text.endswith("\n")}


def dump(data: dict, how: dict) -> str:
    return json.dumps(data, indent=how["indent"], sort_keys=True) + ("\n" if how["newline"] else "")


def short(name: str) -> str:
    return name.split(".")[0].lower()


def network_matches(rec: dict, ip: str, ips: set, names: set) -> bool:
    if ip in ips:
        return True
    seen = list(rec.get("hostnames") or []) + [((rec.get("ssh_probe") or {}).get("hostname") or "")]
    return any(n and short(str(n)) in names for n in seen)


def forget_network(root: Path, ips: set, names: set, site: str | None) -> tuple[list[str], str | None]:
    """Removed 'site: ip' entries of discovery/network.json and its new text (None: unchanged)."""
    f = root / "discovery" / "network.json"
    if not f.is_file():
        return [], None
    text = f.read_text()
    doc = json.loads(text)
    parts = doc["sites"] if isinstance(doc.get("sites"), dict) else {hmlib.DEFAULT_SITE_KEY: doc}
    gone = []
    for key, part in parts.items():
        if site is not None and key != site:
            continue
        hosts = part.get("hosts") or {}
        for ip in [ip for ip, rec in hosts.items() if isinstance(rec, dict) and network_matches(rec, ip, ips, names)]:
            del hosts[ip]
            gone.append(f"{key}: {ip}")
    return gone, (dump(doc, layout(text)) if gone else None)


def forget_named(f: Path, names: set) -> tuple[list[str], str | None]:
    """Removed inventory names under `hosts` of a NAMED_FILES file and the new text (None: unchanged)."""
    if not f.is_file():
        return [], None
    text = f.read_text()
    doc = json.loads(text)
    hosts = doc.get("hosts") or {}
    gone = [h for h in hosts if short(h) in names or h.lower() in names]
    for h in gone:
        del hosts[h]
    return gone, (dump(doc, layout(text)) if gone else None)


def references(root: Path, names: set, ips: set) -> list[str]:
    """Files that still name a forgotten host (word match) or its address: 'path:line'."""
    pats = [re.compile(rf"(?<![\w.-]){re.escape(n)}(?![\w-])", re.I) for n in names]
    pats += [re.compile(rf"(?<![\d.]){re.escape(ip)}(?![\d])") for ip in ips]
    out = []
    kept = sorted(x for x in (root / "discovery").glob("*.json") if x.name not in NOT_SCANNED)   # GitHub issue #325
    for rel in REFERENCE_PATHS + kept:
        p = root / rel
        files = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else []
        for x in files:
            if x.suffix not in REFERENCE_SUFFIXES or ".terraform" in x.parts or x.stat().st_size > 2_000_000:
                continue
            hit = short(x.stem) in names
            try:
                lines = x.read_text(errors="replace").splitlines()
            except OSError:
                continue
            for n, line in enumerate(lines, 1):
                if any(pt.search(line) for pt in pats):
                    out.append(f"{x.relative_to(root)}:{n}")
                    hit = False
                    break
            if hit:
                out.append(str(x.relative_to(root)))   # host_vars/<name>.yml without the name inside
    return out


def dns_lines(cfg: dict, hosts: list[str]) -> list[str] | None:
    """The public DNS data and firewall rules that name the hosts (dns_api.py forget; GitHub issue #313): report
    lines, [] when nothing names them, None when no dns zones are configured."""
    import dns_api
    try:
        s = dns_api.settings(cfg)
        if not s["zones"]:
            return None
        fp = dns_api.forget_plan(cfg, s, hosts)
    except hmlib.ConfigError as e:
        return [f"Public DNS not checked: {e}"]
    if not fp["zones"] and not fp["firewall"] and not fp["other"]:
        return []
    out = ["Public DNS and the firewalls still name it (nothing changed):"] + ["  " + x for x in dns_api.forget_lines(fp)]
    if fp["zones"]:
        out.append(f"  With the user's yes: dns_api.py forget {' '.join(hosts)} --write, then plan and apply each zone.")
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("hosts", nargs="+", metavar="NAME|IP", help="inventory names (short or full) and addresses")
    ap.add_argument("--dry-run", action="store_true", help="only list what would go")
    ap.add_argument("--site", help="network.json: only this site's records")
    a = ap.parse_args(argv)
    try:
        cfg = hmlib.load_config()
        site = hmlib.site_key(hmlib.site(cfg, a.site)) if a.site else None
    except hmlib.ConfigError as e:
        print(f"forget_host: {e}", file=sys.stderr)
        return 2
    root = Path(cfg["_root"])
    ips = {h for h in a.hosts if is_ip(h)}
    names = {short(h) for h in a.hosts if not is_ip(h)}
    inventory = hmlib.load_ansible(root)[0]
    still = sorted(h for h in inventory if short(h) in names)
    if still:
        print(f"forget_host: {', '.join(still)} still in the Ansible inventory: regenerate it after the destroy "
              "(tofu_to_inventory.py / proxmox_to_inventory.py) or remove the host there first.", file=sys.stderr)
        return 3
    try:
        net_gone, net_text = forget_network(root, ips, names, site)
        changes = {"discovery/network.json": (net_gone, net_text)}
        for name in NAMED_FILES:
            changes[f"discovery/{name}"] = forget_named(root / "discovery" / name, names)
    except (ValueError, KeyError, AttributeError) as e:
        print(f"forget_host: a discovery file is not in the expected format ({e}): nothing changed.", file=sys.stderr)
        return 4
    verb = "would drop" if a.dry_run else "dropped"
    for rel, (gone, text) in changes.items():
        if gone:
            if not a.dry_run:
                hmlib.atomic_write(root / rel, text)
            print(f"{rel}: {verb} {', '.join(gone)}")
    if not any(g for g, _ in changes.values()):
        print("Nothing to drop: no discovery record names " + ", ".join(sorted(names | ips)) + ".")
    refs = references(root, names, ips)
    if refs:
        print("Still named here (decide with the user; nothing changed):\n  " + "\n  ".join(refs[:60])
              + (f"\n  … and {len(refs) - 60} more" if len(refs) > 60 else ""))
    dns = dns_lines(cfg, a.hosts)
    if dns:
        print("\n".join(dns))
    print("Also: its Zabbix host (zbx_sync.py plan shows it) and backups are outside these files"
          + ("." if dns is not None else "; public DNS too (no dns zones in homelab.yaml)."))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
