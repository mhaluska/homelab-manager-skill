# routeros/

MikroTik RouterOS 7 configuration as data, managed by the homelab-manager skill over the RouterOS REST API
(`routeros_api.py`, references/windows-appliances.md "RouterOS"). Set the API up first with
`ansible/playbooks/routeros-api-setup.yml`.

- `<host>.yaml`: one file per inventory host, keyed by REST path (`ip/firewall/filter`, `ip/dns`, …). A path has
  either `settings:` (one set of values, e.g. `ip/dns`) or `entries:` (a list). Only the fields listed are
  managed; the device keeps the rest. In a list, `managed: exactly` also removes the entries not listed,
  `absent: true` removes one, and `key:` names the fields that identify an entry (most paths have defaults).
  Firewall rules are matched by their content, then by a unique `comment`; their order is the list's order.
  Write the first version from the device with `routeros_api.py export <host> --paths firewall,dns,…`, so the
  first `plan` shows no changes.
- `export/<host>.rsc`: `/export terse` of the whole device, secret values hidden and redacted
  (`routeros_api.py backup`, and before and after every apply). Git shows what changed between them.

```yaml
ip/dns:
  settings: {servers: 192.0.2.53, allow-remote-requests: "true"}
ip/firewall/address-list:
  managed: exactly
  entries:
    - {list: mgmt, address: 192.0.2.0/24, comment: management}
```

Secrets (passwords, private keys, pre-shared keys) never go here: set them by hand. Binary `/system backup` files
hold them too, so they stay outside Git (`appliances.routeros.backup_dir`).
