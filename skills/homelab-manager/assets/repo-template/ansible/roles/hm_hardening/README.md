# hm_hardening

CIS-style hardening that fixes what `security_audit.py` reports instead of only listing it (class `hardening`,
GitHub issue #249). It wraps the `devsec.hardening` collection's `os_hardening` and `ssh_hardening` roles and adds
its own sshd fixes for the audit's SSH findings. This class owns sshd's own settings and PAM; users, sudo and
`authorized_keys` belong to `hm_users`, sysctl and kernel modules to `hm_kernel`, the firewall to `hm_firewall`.

With the defaults the role changes nothing.

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `hm_hardening_fix` | `[]` | Audit findings to fix with sshd lines: `ssh-password-auth`, `ssh-empty-passwords`, `ssh-x11-forwarding` |
| `hm_hardening_sshd_settings` | `{}` | More sshd settings in the same drop-in, after the fixes: `{Keyword: value}` (booleans become yes/no) |
| `hm_hardening_sshd_include` | `false` | Where `sshd_config` does not include `sshd_config.d`: add the `Include` (OpenSSH 8.2+) instead of writing to the top of `sshd_config` |
| `hm_hardening_os` | `false` | Run `devsec.hardening.os_hardening` (login.defs, PAM, permissions, sysctl, modules, auditd, ...) |
| `hm_hardening_ssh` | `false` | Run `devsec.hardening.ssh_hardening` (a full sshd_config) |
| `hm_hardening_os_vars` | `{}` | devsec `os_*` variables over this role's safe base |
| `hm_hardening_ssh_vars` | `{}` | devsec `ssh_*` / `sshd_*` variables over this role's safe base |
| `hm_hardening_exceptions` | `[]` | Setting ids this host keeps as they are (finding ids and `os-*` sections below; `*` and `?` match) |
| `hm_hardening_honor_audit_accept` | `true` | `security_audit_accept` and every `security_audit_accept_<name>` count as exceptions too |
| `hm_hardening_keys_only_confirm` | `false` | The user's yes to turn SSH passwords off although an account with a password has no key |

The fixes go into `/etc/ssh/sshd_config.d/01-hm-hardening.conf`, which sshd reads before the other files, so the
values win (sshd keeps the first value it reads). Where `sshd_config` does not include `sshd_config.d` (EL8 with
OpenSSH 8.0, or a file a configuration tool such as Rudder replaced) the same lines go to the top of `sshd_config`,
checked with `sshd -t`, and the run says so. The plan (`--check`) shows that change too, not a drop-in sshd would not
read; only with `hm_hardening_ssh` does it show the drop-in, since devsec's `sshd_config` adds the `Include`.
`hm_hardening_sshd_include: true` adds `Include /etc/ssh/sshd_config.d/*.conf` to the top of such an `sshd_config`
instead (OpenSSH 8.2 and later, checked with `sshd -t`) and moves the lines to the drop-in. That changes which values
win: drop-ins already on the host (cloud-init's `PasswordAuthentication yes`, for example) start to apply, so the
plan lists them first. `hm_hardening_fix` works on its own, without `hm_hardening_ssh`.
`hm_hardening_sshd_settings` adds other keywords to that drop-in, for values that differ from the distribution's
(e.g. `{MaxAuthTries: 3, LoginGraceTime: 60}`); after a change `sshd -T` must show them, and a keyword one of the
fixes sets is refused. `PermitRootLogin` stays with `hm_users_root_ssh` (class users).

## Examples

```yaml
# group_vars/os_debian.yml: fix the SSH findings everywhere
hm_hardening_fix: [ssh-password-auth, ssh-empty-passwords, ssh-x11-forwarding]

# host_vars/ct-dev1.yml: this host keeps X11 forwarding and the distribution's PAM
hm_hardening_exceptions: [ssh-x11-forwarding, os-pam]

# full devsec hardening on a group, with TCP forwarding left on for editors' remote sessions
hm_hardening_os: true
hm_hardening_ssh: true
hm_hardening_ssh_vars:
  ssh_allow_tcp_forwarding: "local"
hm_hardening_os_vars:
  os_auth_pw_max_age: 99999     # no password expiry for key-only admins
```

A finding the user accepted in the audit (`security_audit_accept: [ssh-x11-forwarding]`) is an exception here too:
the role does not "fix" what the user decided to keep. Set `hm_hardening_honor_audit_accept: false` to fix it anyway.

## Exception ids

- Finding fixes: `ssh-password-auth`, `ssh-empty-passwords`, `ssh-x11-forwarding`. With `hm_hardening_ssh`, the
  first and the last also keep devsec's `ssh_server_password_login` / `ssh_x11_forwarding` on.
- devsec `os_hardening` sections: `os-auditd`, `os-cron`, `os-limits`, `os-login-defs`, `os-minimize-access`,
  `os-pam`, `os-modprobe`, `os-profile`, `os-securetty`, `os-suid-sgid`, `os-sysctl`, `os-user-accounts`,
  `os-rhosts`, `os-netrc`, `os-yum`, `os-apt`, `os-selinux`.

Turned off without an exception:
- where the skill owns another class on the host (`hm_owned_classes`, from `ansible/ownership.yml`): `kernel` →
  `os-sysctl`, `os-limits`, `os-modprobe`; `users` → `os-user-accounts`; `mac` → `os-selinux`; `packages` →
  `os-apt`, `os-yum` (one owner per file);
- in a container (LXC, Docker): `os-sysctl`, `os-modprobe`, `os-auditd`, `os-securetty`;
- always: devsec's fstab mount options (`os_mnt_*`, the storage class's) and `ufw_manage_defaults` (the firewall
  class's). `hm_hardening_os_vars` can turn any of them back on.

The safe base under `hm_hardening_ssh_vars`: the port and addresses sshd uses now (IPv6 only where the host has it),
`PermitRootLogin prohibit-password` when Ansible connects as root (else `no`), `MaxAuthTries 6` (an agent with
several keys), SFTP on (scp and Ansible's file transfer use it), the SSH client config untouched, and
`Include /etc/ssh/sshd_config.d/*.conf` at the top so the drop-ins of this role, `hm_users` and
`ssh-keys-only.yml` keep working. devsec's other defaults stay, among them `AllowTcpForwarding no`,
`AllowAgentForwarding no` and `AuthenticationMethods publickey`.

## Security audit findings and their fixes

`security_audit.py` finding keys (`<name>` is a user, share, path or container), and what fixes each as data:

| Finding | Fixed by |
|---|---|
| `ssh-password-auth` | `hm_hardening_fix: [ssh-password-auth]` (or `hm_hardening_ssh`) |
| `ssh-empty-passwords` | `hm_hardening_fix: [ssh-empty-passwords]` (or `hm_hardening_ssh`) |
| `ssh-x11-forwarding` | `hm_hardening_fix: [ssh-x11-forwarding]` (or `hm_hardening_ssh`) |
| `ssh-root-login` | `hm_users_root_ssh: prohibit-password` (class users; its own sshd drop-in) |
| `empty-password-<name>`, `password-<name>` | `hm_users_users: [{name: <name>, password_lock: true}]` |
| `uid0-<name>` | `hm_users_users: [{name: <name>, state: absent}]` after checking who created it |
| `sudo-nopasswd-<name>` | `hm_users_sudo_rules` / the user's `sudo:` rule without `NOPASSWD` |
| `no-firewall` | `hm_firewall_backend` and `hm_firewall_rules` (role `hm_firewall`) |
| `firewall-unknown` | information: run the audit playbook again, or set `hm_firewall_backend` |
| `no-auto-updates` | `hm_autoupdates_enabled: true` (role `hm_autoupdates`) |
| `listen-<service>` (telnet, ftp, docker-api, redis, memcached, mongodb, elasticsearch, rpcbind) | stop it: `hm_services: [{name: ..., state: stopped, enabled: false}]`, remove it: `hm_packages_absent`, or bind it to loopback with `hm_files`; or limit it with `hm_firewall_rules` |
| `smb1`, `smb-guest-<share>`, `smb-guest-write-<share>` | the Samba configuration as a managed file (`hm_files`): `server min protocol = SMB2_10`, `valid users` |
| `nfs-world-<path>`, `nfs-no-root-squash-<path>` | `/etc/exports` as a managed file (`hm_files`) with the client networks and `root_squash` |
| `container-socket-<name>`, `container-privileged-<name>` | the container's definition (`docker-containers.yml`, compose): no socket, a socket proxy, no `privileged` |
| `cloudflared-<version>` | `hm_packages_present` with the current cloudflared, or the patch playbooks |
| `zabbix-agent-system-run`, `zabbix-agent-remote-commands`, `zabbix-agent-server-wide`, `zabbix-agent-allow-root`, `zabbix-agent-no-tls` | the `zabbix_agent2` role and `zabbix/config.yaml` (references/monitoring.md) |
| `pbs-datastore-admin-<user>-<store>`, `pbs-datastore-poweruser-<user>-<store>` | the Proxmox Backup Server's ACL (by hand, references/security.md); `hm_backup` never needs prune rights |
| `sshd-unreadable` | information: `sshd -T` failed on the host |
| Proxmox (`pve-*`), port forward (`forward-*`), network scan, update and Mac findings | not host settings: references/security.md |

## Safety

- **SSH**: before passwords go off (`ssh-password-auth`, or `hm_hardening_ssh` without the exception), the role
  stops when an account with a password and a login shell has no SSH key, as `ssh-keys-only.yml` does
  (`hm_hardening_keys_only_confirm: true` is the user's yes). Keys from an `AuthorizedKeysCommand` are not seen.
  sshd_config and the drop-in are read first; after the change `sshd -t` and the effective values (`sshd -T`) are
  checked, sshd restarts where `ssh.socket` triggers it and reloads elsewhere, and a fresh SSH login from the
  controller (no shared connection) must work. Any failure puts both files back over the session still open,
  restarts sshd and fails the run. devsec's own "Restart sshd" handler runs once more at the end of the play with
  the tested configuration.
- **PAM**: `/etc/pam.d`, `/etc/security` and `/etc/login.defs` are copied to `/run/hm-hardening` before
  `os_hardening`; afterwards a fresh SSH login (and `sudo -n true` where sudo needs no password) must work, else they
  are copied back. Other devsec changes stay; make the broken section an exception and run again.
- Risky (marked in plans, the user's yes first): every sshd and PAM change, `os-user-accounts` (shells of system
  accounts), `os-suid-sgid` (removes setuid bits), `os-apt` / `os-yum` (removes legacy packages).
- `--check` shows the changes; devsec's tasks are check-mode safe.

## OS families

Debian, Ubuntu, EL, openSUSE, Arch: both parts. Alpine: SSH only (devsec's `os_hardening` has no Alpine support).

## Testing

`molecule test` (Docker; `MOLECULE_IMAGE` picks the distribution) applies both devsec roles and the fixes with
exceptions from both lists, checks idempotence and `--check`, and verifies `sshd -T` and login.defs.
`molecule test -s no-include` removes the `Include` from `sshd_config` first and applies the fixes alone: the lines
at the top of `sshd_config`, no drop-in, the values in `sshd -T`.
