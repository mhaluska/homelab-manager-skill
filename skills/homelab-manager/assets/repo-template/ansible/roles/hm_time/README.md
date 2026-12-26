# hm_time

Time zone and time synchronisation with chrony as data (setting class `time`). Data lives in the inventory
(`group_vars/all` → `site_<name>` → `os_<family>` → `host_vars/<host>`); with the empty defaults the role changes
nothing.

| Variable | Default | What |
|---|---|---|
| `hm_time_servers` | `[]` | NTP sources: host names or `{host, pool, options}`; chrony is installed, configured and started |
| `hm_time_timezone` | `null` | e.g. `Europe/Prague` or `UTC`; `null`: not managed |
| `hm_time_rtc_utc` | `false` | `true`: the hardware clock is read as UTC, not local time; `false`: not managed |
| `hm_time_makestep` | `"1.0 3"` | chrony `makestep` |
| `hm_time_chrony_extra` | `[]` | more `chrony.conf` lines (e.g. `allow 192.0.2.0/24` to serve time) |

```yaml
# group_vars/all/time.yml
hm_time_timezone: Europe/Prague
hm_time_servers:
  - ntp1.example.com
  - {host: pool.ntp.org, pool: true}
```

Behaviour:
- The role owns the whole `chrony.conf` (`/etc/chrony/chrony.conf` on Debian/Ubuntu and Alpine, `/etc/chrony.conf`
  elsewhere): sources come only from this data, not from DHCP or `sources.d`, so drift shows up as a diff.
- `systemd-timesyncd` is stopped and disabled where it exists (Ubuntu, Arch): two clients would fight.
- A configuration change restarts chrony (`chrony` on Debian/Ubuntu, `chronyd` elsewhere).
- `hm_time_rtc_utc: true` runs `timedatectl set-local-rtc 0` where `timedatectl show` says `LocalRTC=yes` (`LOCAL` in
  `/etc/adjtime`, common on VMs from old installs). Proxmox gives Linux guests a UTC clock, so such a VM boots with a
  wrong time until NTP corrects it. `check-updates.yml` lists those VMs.
  - The command also writes the system time to the hardware clock, so it runs only when the clock is synchronised
    (`NTPSynchronized=yes`). Otherwise the host is skipped with a message, e.g. right after this role installed
    chrony: run it again.
  - Containers (no clock of their own) and hosts without `timedatectl` are skipped.
  - **Leave it off on a machine that also boots Windows**: Windows expects local time in the hardware clock.
- Check mode: starting chrony is left out while the package is still to be installed.

OS families: Debian/Ubuntu, RedHat (EL), Suse, Alpine and Arch (`vars/<family>.yml`: package, service, file
paths). Test: `molecule test` in this directory.
