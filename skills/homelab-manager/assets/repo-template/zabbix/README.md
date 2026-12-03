# zabbix/

Zabbix monitoring as data, managed by the homelab-manager skill (references/monitoring.md).

- `config.yaml`: what the skill manages on the Zabbix server: host groups, wrapper templates, hosts (groups,
  templates, tags, macros, interfaces, inventory, proxy, status), web and TLS checks, services and SLAs, and with
  the admin token global macros and objects. Write the first version from what the server has now with
  `zabbix_api.py init-config`, so the first `plan` shows no changes. A key that is present is managed exactly; a key
  left out is left alone.
- `objects:` in `config.yaml`: any other Zabbix object by kind: dashboards (with a per-site overview built from
  `zabbix.site_groups`), template dashboards, maps, images, icon maps, value maps, scheduled reports, proxies and
  proxy groups, global settings and housekeeping, global scripts, connectors, event correlation, modules, actions,
  media types, network discovery, regular expressions, and items, triggers, graphs and LLD rules on managed hosts.
  Other objects are referenced by name (`{hostgroup: Home}`, `{item: system.cpu.util, host: web1}`), never by id.
  Users, user groups, roles, API tokens and authentication only with `zabbix.manage_access: true` in `homelab.yaml`.
  `zabbix_api.py init-config --with <kinds> --admin` adds what the server has now.

  ```yaml
  objects:
    dashboard:
      - name: Sites
        generate: site_overview              # pages from zabbix.site_groups
        share: {users: {alice: read-write}, groups: {Ops: read}}
    item:
      - {host: web1, key: "custom.temp", params: {name: Temperature, type: 0, value_type: 0, delay: 1m}}
  ```
- `plan.json`: the last `zabbix_api.py plan`, applied once with `zabbix_api.py apply zabbix/plan.json` after your
  yes, then deleted (not committed).
- `export/`: `zabbix_api.py export`, the managed part of the server as Zabbix has it, without secret values
  (`export/objects/<kind>.yaml` with `--objects <kinds>` or `--all`: objects as `config.yaml` takes them); and
  `rollback-*.yaml`, the version of a template before `template-import` replaced it.
- `templates/`: official template files `zabbix_api.py template-fetch` downloaded, before they are imported.

Secret values (a macro's password, an SNMP community) are never written here: `{secret: <name>}` names a
`secrets:` entry of kind env in `homelab.yaml`, and `apply` runs under `with_secrets.py` with it.
