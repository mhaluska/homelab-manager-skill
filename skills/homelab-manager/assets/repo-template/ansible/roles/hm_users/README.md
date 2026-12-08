# hm_users

Users, groups, sudo rules and SSH `authorized_keys` as data (setting class `users`). Data lives in the inventory
(`group_vars/all` → `site_<name>` → `os_<family>` → `host_vars/<host>`); with the empty defaults the role changes
nothing.

| Variable | Default | What |
|---|---|---|
| `hm_users_groups` | `[]` | `{name, gid?, state}`; created before the users, removed (`state: absent`) after them |
| `hm_users_users` | `[]` | `{name, uid?, group?, groups?, groups_exclusive?, shell?, comment?, home?, state, authorized_keys, exclusive_keys, sudo, password_lock?, remove_home?}` |
| `hm_users_sudo_rules` | `[]` | `{name, content, state?}` → `/etc/sudoers.d/hm-<name>` |
| `hm_users_root_ssh` | `null` | `PermitRootLogin` `no` or `prohibit-password` in an sshd drop-in; `null`: not managed |
| `hm_users_root_ssh_force` | `false` | allow `no` while Ansible itself logs in as root |
| `hm_users_sshd_dropin_name` | `20-hm-users.conf` | the drop-in under `/etc/ssh/sshd_config.d/` |
| `hm_users_install_sudo` | `true` | install sudo when a rule needs it |

```yaml
# group_vars/all/users.yml
hm_users_groups:
  - {name: admins, gid: 2000}
hm_users_users:
  - name: alice
    groups: [admins]
    shell: /bin/bash
    authorized_keys: ["ssh-ed25519 AAAA... alice@laptop"]
    exclusive_keys: true
    sudo: "ALL=(ALL) NOPASSWD: ALL"
    password_lock: true
hm_users_root_ssh: prohibit-password
```

Behaviour:
- `groups` are added to the user's other groups unless `groups_exclusive: true`. An entry without `groups`
  leaves group membership alone, e.g. keys only for an existing account such as `root`.
- `exclusive_keys: true` makes `authorized_keys` exactly the listed keys (an empty list removes every key).
- A user's `sudo` rule goes to `/etc/sudoers.d/hm-user-<name>`; a listed user without one has that file removed.
  Every sudoers file is checked with `visudo -cf` before it is written, and `/etc/sudoers` gets
  `@includedir /etc/sudoers.d` when it has no include line.
- Passwords are never set from data (no secrets in `group_vars`); `password_lock: true` locks the password.
- `state: absent` removes a user but keeps the home directory unless `remove_home: true`.
- The root drop-in is written only where `sshd_config` includes `sshd_config.d` (OpenSSH 8.2+). Elsewhere (EL8,
  or a `sshd_config` a configuration tool replaced) the host is reported and left alone; on OpenSSH 8.2+
  `hm_hardening_sshd_include: true` adds the `Include`. The handler runs `sshd -t`, then restarts a socket-triggered sshd or reloads it.
- In check mode, keys of users that don't exist yet are left out (the user task already shows the change).

Fixes security_audit findings: `ssh-root-login` (with `hm_users_root_ssh`), and `sudo-nopasswd-<who>` once the
rule is rewritten in data without NOPASSWD (or accepted in the audit's accept list where it is intended).
Other sshd settings belong to `hm_hardening`.

Risky (marked in the plan, applied only after a yes): new or changed sudo rules, key removal through
`exclusive_keys`, users or groups with `state: absent`, `hm_users_root_ssh`.

OS families: Debian/Ubuntu, RedHat (EL), Suse, Alpine and Arch (`vars/<family>.yml`: sudo package, `visudo` and
`sshd` paths). Test: `molecule test` in this directory.
