# hm_services

Services, systemd units and timers, and cron jobs as data (setting class `services`). Data lives in the inventory
(`group_vars/all` → `site_<name>` → `os_<family>` → `host_vars/<host>`); with the empty defaults the role changes
nothing.

| Variable | Default | What |
|---|---|---|
| `hm_services` | `[]` | `{name, state: started\|stopped, enabled: bool}`; an omitted key is left as it is |
| `hm_services_units` | `[]` | `{name: <unit>.<suffix>, content, state, restart_on_change?}` in `/etc/systemd/system` |
| `hm_services_timers` | `[]` | `{name, on_calendar, command, user?, description?, randomized_delay?, state}` → `hm-<name>.service` + `.timer` |
| `hm_services_cron` | `[]` | `{name, job, minute, hour, day, month, weekday \| special_time, user, cron_file?, state}` |
| `hm_services_cron_daemon` | `true` | install and start the cron daemon when there are jobs |

```yaml
# host_vars/app1/services.yml
hm_services_units:
  - name: myapp.service
    content: |
      [Unit]
      Description=My app
      [Service]
      ExecStart=/usr/local/bin/myapp
      [Install]
      WantedBy=multi-user.target
hm_services:
  - {name: myapp, state: started, enabled: true}
  - {name: cups, state: stopped, enabled: false}
hm_services_timers:
  - {name: cleanup, on_calendar: "*-*-* 03:15", command: /usr/local/bin/cleanup}
hm_services_cron:
  - {name: backup-check, job: /usr/local/bin/check-backup, minute: "*/30"}
```

Behaviour:
- Order: unit and timer files, `systemctl daemon-reload` (only after a change), services, timers, cron.
- A changed unit restarts its service when `hm_services` wants it `started`.
- `state: absent` units and timers are stopped and disabled before their files go.
- Check mode leaves out services and timers whose unit this run would create, and cron jobs when the cron daemon
  isn't installed yet: the file tasks already show those changes.
- Units and timers need systemd: on Alpine (OpenRC) the role stops with a message when they're set; services and
  cron jobs work there (`rc-service`, busybox `crond`). Busybox `crond` reads no `/etc/cron.d`, so a job with
  `cron_file` stops the role there too.

OS families (`vars/<family>.yml`: cron package and service): Debian/Ubuntu `cron`, RedHat `cronie`/`crond`,
Suse `cronie`/`cron`, Alpine busybox `crond`, Arch `cronie`. Test: `molecule test` in this directory.
