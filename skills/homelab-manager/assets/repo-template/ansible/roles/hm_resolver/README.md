# hm_resolver

DNS resolver and `/etc/hosts` entries as data (setting class `resolver`). Data lives in the inventory
(`group_vars/all` → `site_<name>` → `os_<family>` → `host_vars/<host>`); with the empty defaults the role changes
nothing.

| Variable | Default | What |
|---|---|---|
| `hm_resolver_nameservers` | `[]` | name server IP addresses |
| `hm_resolver_search` | `[]` | search domains |
| `hm_resolver_options` | `[]` | `resolv.conf` `options` (file backend) |
| `hm_resolver_backend` | `auto` | `auto`, `resolved` or `file` |
| `hm_resolver_hosts` | `[]` | `{ip, names}` lines in a marked block of `/etc/hosts` |

```yaml
# group_vars/site_home/resolver.yml
hm_resolver_nameservers: [192.0.2.53, 192.0.2.54]
hm_resolver_search: [home.example.com]
hm_resolver_hosts:
  - {ip: 192.0.2.10, names: [nas.home.example.com, nas]}
```

Backends (`auto` picks one per host):
- `resolved`: `/etc/resolv.conf` is a link into `/run/systemd/resolve` → the drop-in
  `/etc/systemd/resolved.conf.d/90-homelab-manager.conf` (`DNS=`, `Domains=`) and a restart of systemd-resolved.
- `file`: everything else (Alpine always) → `/etc/resolv.conf` is written (a symlink is replaced by the file). Where
  NetworkManager runs, `/etc/NetworkManager/conf.d/90-homelab-manager-dns.conf` (`dns=none`) stops it from
  rewriting the file. A DHCP client or `resolvconf` package that rewrites `resolv.conf` still wins: configure it
  or switch it off.

`/etc/hosts` keeps its other lines; only the block between the `homelab-manager hm_resolver` markers is managed.
Files that a container bind-mounts (`/etc/resolv.conf`, `/etc/hosts`) are written in place.

Risky: a wrong name server breaks name resolution, package installs included; roll it out on one host first.
Test: `molecule test` in this directory.
