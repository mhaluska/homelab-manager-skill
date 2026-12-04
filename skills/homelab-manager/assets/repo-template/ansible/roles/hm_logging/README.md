# hm_logging

journald settings, syslog forwarding and logrotate rules as data (setting class `logging`). Data lives in the
inventory (`group_vars/all` → `site_<name>` → `os_<family>` → `host_vars/<host>`); with the empty defaults the role
changes nothing.

| Variable | Default | What |
|---|---|---|
| `hm_logging_journald` | `{}` | `[Journal]` settings in `/etc/systemd/journald.conf.d/90-homelab-manager.conf` |
| `hm_logging_forward` | `null` | `{host, port: 514, protocol: udp\|tcp, filter?}`: forward everything to a syslog server |
| `hm_logging_logrotate` | `[]` | `{name, path (one or a list), options, state}` → `/etc/logrotate.d/hm-<name>` |

```yaml
# group_vars/all/logging.yml
hm_logging_journald: {Storage: persistent, SystemMaxUse: 500M}
hm_logging_forward: {host: logs.example.com, port: 514, protocol: tcp}
hm_logging_logrotate:
  - name: myapp
    path: /var/log/myapp/*.log
    options: [daily, rotate 14, compress, missingok, notifempty]
```

Behaviour:
- journald: true/false values become `yes`/`no`; a change restarts systemd-journald. Not applied (reported) on
  hosts without systemd (Alpine).
- Forwarding: rsyslog (Debian/Ubuntu, EL, Suse, Alpine) gets an `omfwd` action with an in-memory queue that retries
  forever, so a server outage doesn't block local logging; Arch uses syslog-ng (`conf.d` drop-in, included from
  `syslog-ng.conf`). The configuration is tested (`rsyslogd -N1`, `syslog-ng --syntax-only`) before the restart.
- logrotate is installed when there are rules; `state: absent` removes a rule file.
- A log directly in `/var/log` on Ubuntu (group-writable by `syslog`) needs `su root syslog` in the rule's `options`,
  or logrotate skips it.
- Check mode leaves out what needs a package this run would install.

Risky: forwarding sends every log line (possibly with secrets in them) to the target: use TCP inside a trusted
network, or terminate TLS on a relay. Test: `molecule test` in this directory.
