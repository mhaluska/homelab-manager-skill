# hm_autoupdates

Automatic updates as data (setting class `autoupdates`). Data lives in the inventory (`group_vars/all` →
`site_<name>` → `os_<family>` → `host_vars/<host>`); with `hm_autoupdates_enabled: null` (the default) the role
changes nothing.

| Variable | Default | What |
|---|---|---|
| `hm_autoupdates_enabled` | `null` | `true` on, `false` off, `null` not managed |
| `hm_autoupdates_policy` | `{}` | merged over `hm_autoupdates_policy_defaults` |
| `hm_autoupdates_policy_defaults` | see below | `security_only: true`, `reboot: false`, `reboot_time: "04:00"`, `schedule: null`, `remove_unused: false`, `origins: []`, `mail: ""` |

```yaml
# group_vars/all/autoupdates.yml
hm_autoupdates_enabled: true
hm_autoupdates_policy: {security_only: true, reboot: true, reboot_time: "04:30"}
# host_vars/db1/autoupdates.yml: no unattended reboots for the database
hm_autoupdates_policy: {security_only: true, reboot: false}
```

Per OS family (`vars/<family>.yml` and `vars/Ubuntu.yml` pick `tasks/<method>.yml` and the origins):

| Family | How | Files |
|---|---|---|
| Debian/Ubuntu | unattended-upgrades, `apt-daily-upgrade.timer` | `20auto-upgrades`, `52homelab-manager-unattended-upgrades` (`#clear`s the origins of `50unattended-upgrades`, so only the policy's apply) |
| RedHat (EL) | dnf-automatic, `dnf-automatic.timer` | `[commands]` of `/etc/dnf/automatic.conf` (`upgrade_type`, `apply_updates`, `reboot` on dnf 4.11+) |
| Suse | `hm-autoupdates.timer` → `/usr/local/sbin/hm-autoupdates` | `zypper patch [--category security]`; reboot via `shutdown -r <reboot_time>` when `zypper needs-rebooting` says so |
| Arch | the same timer | `pacman -Syu` (no security channel: every update); reboot when the running kernel's modules are gone |
| Alpine | `/etc/periodic/daily/hm-autoupdates` (busybox crond) | `apk upgrade`; reboot right after, when needed |

`schedule` (systemd OnCalendar) replaces the timer's schedule through a drop-in (apt, dnf) or sets the
homelab-manager timer (default daily 03:30). `false` turns the periodic run or timer off but leaves packages
installed.

Fixes the security_audit finding `no-auto-updates`: the audit then sees unattended-upgrades installed,
`APT::Periodic::Unattended-Upgrade` on and `apt-daily-upgrade.timer` enabled, or `dnf-automatic.timer` enabled with
`apply_updates = yes`.

Risky: `reboot: true` reboots hosts unattended (keep it off for hosts others depend on, or stagger `reboot_time`
per group). Test: `molecule test` in this directory.
