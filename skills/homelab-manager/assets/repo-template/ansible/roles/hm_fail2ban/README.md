# hm_fail2ban

fail2ban from data (class `fail2ban`, GitHub issue #249). With the defaults (`hm_fail2ban_enabled: null`) it
changes nothing.

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `hm_fail2ban_enabled` | `null` | `true`: install, configure, run; `false`: stop and disable (stays installed); `null`: leave it |
| `hm_fail2ban_jails` | `{}` | `{jail: {setting: value}}` |
| `hm_fail2ban_defaults` | `{}` | `[DEFAULT]` settings for every jail |
| `hm_fail2ban_ignoreip` | `hm_firewall_management_sources` | Never banned (localhost always) |
| `hm_fail2ban_backend` | `null` | Log source; `null`: the journal (`systemd`), Alpine `auto` (log files) |
| `hm_fail2ban_banaction` | `null` | How bans are applied; `null`: from `hm_firewall_backend` (`nftables-multiport`, `firewallcmd-rich-rules`, `ufw`), else fail2ban's default |
| `hm_fail2ban_install_epel` | `true` | EL: install `epel-release` for the package |

Everything goes into `/etc/fail2ban/jail.d/hm-fail2ban.local`. A jail fail2ban ships (`sshd`, `nginx-http-auth`,
...) takes its filter and log path from fail2ban; values here win. Booleans are written `true`/`false`, lists
space-separated.

## Example

```yaml
hm_fail2ban_enabled: true
hm_fail2ban_defaults: {bantime: 1h, findtime: 10m, maxretry: 5}
hm_fail2ban_jails:
  sshd: {enabled: true, mode: aggressive}
  nginx-http-auth: {enabled: true}
```

## Safety

- The admin networks (`hm_firewall_management_sources`, or `hm_fail2ban_ignoreip`) are never banned, so a mistyped
  password never locks an admin out.
- The new file is tested with `fail2ban-client -t` before fail2ban reloads it; a configuration that fails the test is
  put back as it was and the run fails.
- On EL the role installs `fail2ban-server` (not the `fail2ban` meta package, whose `fail2ban-firewalld` would force
  firewalld bans on hosts without firewalld).

## OS families

Debian, Ubuntu, EL (EPEL), openSUSE, Alpine (OpenRC, log files), Arch.

## Testing

`molecule test` runs an `sshd` jail on the journal, checks idempotence and `--check`, and verifies the jail's
settings with `fail2ban-client`.
