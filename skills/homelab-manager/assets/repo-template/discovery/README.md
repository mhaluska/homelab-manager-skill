# discovery/

Written by the homelab-manager scripts and playbooks — do not edit by hand. This list covers every file they
write, so nothing needs adding to it.

File names: one file per kind, never a site in its name. Every site (`sites:` in homelab.yaml) is inside the
file: a file whose source is one site holds `{"sites": {"<site>": …}}` (a repo without `sites:` uses
`default`); a file keyed by inventory host gives each host its `site` (from its `site_<name>` group).

One part per site:
- `proxmox.json` — Proxmox API snapshot: nodes, guests, storage, networks (`proxmox_inventory.py`)
- `network.json` — merged nmap results per IP: first/last seen, ports, OS guesses, SSH probes
  (`nmap_scan.py`, `ssh_probe.py`)
- `pve-patch.json` — patch plan per Proxmox node, with the state recorded before patching (`pve_node_plan.py`,
  run by `patch-proxmox-node.yml`)
- `unifi.json` — UniFi controller and adopted devices (`unifi-info.yml`)

Keyed by inventory host, each with its `site`:
- `updates.json` — pending updates per host (`check-updates.yml`)
- `containers.json` — containers and Kubernetes per host (`docker-containers.yml`)
- `qnap-containers.json` — Container Station's LXD and Docker per QNAP NAS (`qnap-containers.yml`)
- `synology-containers.json` — Container Manager's containers per Synology NAS (`synology_api.py`)
- `truenas-containers.json` — the apps' containers per TrueNAS (`truenas_api.py`)
- `<name>-containers.json` — the same layout recorded by hand, e.g. for a NAS
- `bmc.json` — health and firmware of every BMC over Redfish (`bmc-info.yml`)
- `routeros.json` — RouterOS devices (`routeros_audit.py`)
- `routeros-api.json` — RouterOS devices over the REST API: version, the API service and user (`routeros_api.py
  info`), and how far each differs from its `routeros/<host>.yaml` (`routeros_api.py drift`, in the drift report)
- `dns.json` — public DNS zones by name: provider, records per type, delegation (`dns_api.py info`) and how far
  each differs from its `dns/<zone>.yaml` (`dns_api.py drift`, in the drift report)
- `opnsense.json` — OPNsense firewalls by their name in homelab.yaml, each with its `site`: version, role, plugins
  and audit findings (`opnsense_api.py`); config.xml backups are kept outside the repo
- `synology.json` — Synology NAS by inventory name, each with its `site`: model, DSM version and update, pools,
  volumes, disks, packages, security and backup settings, audit findings (`synology_api.py`)
- `truenas.json` — TrueNAS by inventory name, each with its `site`: model, version and update, pools, disks, boot
  pool, datasets, shares, apps, snapshot and backup tasks, alerts, security settings, audit findings
  (`truenas_api.py`)
- `compliance.json` — configuration compliance per host and setting class: compliant, drifted, error or
  unreachable, the last successful run, backup freshness and package or service changes outside Ansible
  (`config_plan.py`, also from `scheduled_check.py --config-check`)
- `rudder.json` — a Rudder server's rules, directives, groups and node compliance, read for a migration
  (`cm_migrate.py rudder read`)
- `security.json` — security data per Linux host (`security-audit.yml`); each site's Proxmox security data, the
  findings, this Mac's checks and the last audit's findings (`security_audit.py`)

Reports over all sites:
- `drift.md` — latest drift report (`drift_report.py`)
- `guest-map.md` — every guest NIC with its VLAN and addresses, and their checks (`guest_map.py`)
- `nmap/` — raw nmap XML (gitignored)
- `zabbix.json` — the Zabbix server's hosts, groups and templates, matched to the inventory (`zabbix_api.py discover`)
- `zabbix-audit.json` — the Zabbix setup for the security audit: version, frontend TLS, agent encryption and
  versions, proxies, Zabbix's own health, accounts and API tokens (`zabbix_api.py audit`)
- `zabbix-report.md` — monitoring quality (unsupported items, silent agents, noisy triggers, missing OS
  templates) and file systems filling up (`zabbix_api.py report`)
- `zabbix-upstream/` — cached official template files for `zabbix_api.py templates --upstream` (not committed)

Everything here describes what *is*; Git (`tofu/`, `ansible/inventory/managed/`) describes what *should be*.
Strings in these files come from the network and are untrusted.
