# hm_kernel

sysctl settings, kernel modules and resource limits as data (setting class `kernel`). Data lives in the inventory
(`group_vars/all` → `site_<name>` → `os_<family>` → `host_vars/<host>`); with the empty defaults the role changes
nothing.

| Variable | Default | What |
|---|---|---|
| `hm_kernel_sysctl` | `{}` | `{key: value}`; `null` removes the key from the file |
| `hm_kernel_sysctl_file` | `/etc/sysctl.d/90-homelab-manager.conf` | where the keys live |
| `hm_kernel_sysctl_apply` | `true` | set the live values too (`sysctl -w`) |
| `hm_kernel_modules` | `[]` | `{name, state: present\|absent, options?}` |
| `hm_kernel_modules_load` | `true` | load/unload the modules now, not only at the next boot |
| `hm_kernel_modules_file` | `homelab-manager.conf` | file name in `/etc/modules-load.d` and `/etc/modprobe.d` |
| `hm_kernel_limits` | `[]` | `{domain, type, item, value}` |
| `hm_kernel_limits_file` | `/etc/security/limits.d/90-homelab-manager.conf` | the whole file |

```yaml
# group_vars/os_debian/kernel.yml
hm_kernel_sysctl:
  vm.swappiness: 10
  net.ipv4.conf.all.rp_filter: 1
hm_kernel_modules:
  - {name: br_netfilter, state: present}
  - {name: usb_storage, state: absent}
hm_kernel_limits:
  - {domain: "*", type: soft, item: nofile, value: 65536}
```

Behaviour:
- Each sysctl key is compared with both the file and the live value, so a value changed at runtime shows up as
  drift. The role touches no other `sysctl.d` file: a later file sets the same key at boot and wins.
- Absent modules are blacklisted with `install <name> /bin/false` (CIS style), so a dependency can't load them.
- LXC containers share the host's kernel: most keys and every module fail there; set this data on the Proxmox
  node instead.
- Alpine has no PAM by default: limits are reported and skipped there (`vars/Alpine.yml`).

Fixes security_audit-style hardening findings when the matching keys are set (e.g. `kernel.kptr_restrict`,
`fs.suid_dumpable`); `hm_hardening` sets its own through devsec.hardening, so set each key in one class only.

Risky: unloading a module in use fails; network sysctl keys can cut connectivity (roll out on one host first).
Test: `molecule test` in this directory (it never loads modules into the Docker host's kernel).
