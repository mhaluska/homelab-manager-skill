# hm_backup

File backups with restic, borg or the Proxmox Backup Server client: install, repositories, schedule, retention,
secrets from `with_secrets.py` or the vault, and a freshness marker the compliance report reads (class `backup`,
GitHub issue #249). With the defaults (`hm_backup_tool: null`) it changes nothing.

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `hm_backup_tool` | `null` | `restic`, `borg` or `pbs` |
| `hm_backup_repositories` | `[]` | Where backups go; every run goes to each (fields below) |
| `hm_backup_paths` | `[]` | What to back up |
| `hm_backup_excludes` | `[]` | Patterns to leave out |
| `hm_backup_schedule` | `daily` | systemd `OnCalendar` |
| `hm_backup_random_delay` | `30min` | systemd `RandomizedDelaySec` |
| `hm_backup_cron` | `17 3 * * *` | The schedule on hosts without systemd (Alpine) |
| `hm_backup_retention` | `{}` | `{last, hourly, daily, weekly, monthly, yearly}`; empty: nothing is ever deleted |
| `hm_backup_pbs_prune` | `false` | pbs: prune from the client (needs a token that may delete backups) |
| `hm_backup_password_env` | `null` | Controller environment variable with the repositories' password |
| `hm_backup_pre_commands` | `[]` | Commands before the backup (a database dump); a failing one stops the run |
| `hm_backup_borg_encryption` | `repokey-blake2` | borg: encryption of new repositories |
| `hm_backup_max_age_hours` | `26` | A backup older than this is stale |

A repository (a plain string is its `url`): `name` (letters, digits, `-`, `_`), `url` (restic: `sftp:...`,
`s3:...`, `rest:...`, a path; borg: `ssh://user@host/./repo` or a path; pbs: `user@realm!token@host:datastore`),
`password_env` (overrides `hm_backup_password_env`; pbs: the token secret), `secret_env` (`{variable on the host:
controller environment variable}`, e.g. S3 keys), `env` (plain settings), `ssh_key` (borg), `fingerprint` and
`namespace` (pbs), `init` (restic and borg: create the repository when missing, default `true`).

## Secrets

Secrets are never in the data. A repository's password comes from the controller environment variable named in its
`password_env` or in `hm_backup_password_env`, which `with_secrets.py` sets from the keychain, or from the variable
`hm_backup_password` (Ansible Vault). They are written on the host to `/etc/hm-backup/<name>.env` (root, 0600) and
never shown in the output (`no_log`). A real run without them stops before changing anything; a `--check` run
without them (the scheduled compliance check) skips only the comparison of those files.

```sh
with_secrets.py restic_nas -- ansible-playbook playbooks/config.yml -e target=ct-files1 --tags backup
```

## Example

```yaml
hm_backup_tool: restic
hm_backup_password_env: RESTIC_PASSWORD
hm_backup_repositories:
  - name: nas
    url: sftp:backup@nas.example.com:/srv/restic/ct-files1
  - name: offsite
    url: s3:https://s3.example.com/homelab-backups/ct-files1
    secret_env: {AWS_ACCESS_KEY_ID: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY: AWS_SECRET_ACCESS_KEY}
hm_backup_paths: [/etc, /srv]
hm_backup_excludes: ["/srv/**/cache"]
hm_backup_retention: {daily: 7, weekly: 4, monthly: 6}
hm_backup_pre_commands: ["pg_dumpall -U postgres > /srv/dumps/all.sql"]
```

## What runs on the host

`/usr/local/sbin/hm-backup` backs up to each repository in turn, then prunes with the retention (restic `forget
--prune` of its own `hm-backup` snapshots; borg `prune` of this host's archives and `compact`; pbs only with
`hm_backup_pbs_prune`, prune jobs on the server are the better place). One failing repository does not stop the
others. A lock stops overlapping runs. It runs from `hm-backup.timer` (`Persistent=true`: a missed run happens at
the next boot) or, without systemd, from root's crontab (log `/var/log/hm-backup.log`).

## Freshness

When every repository succeeded, the script writes the time (epoch seconds) to `/var/lib/hm-backup/last-success`
(per repository: `last-success-<name>`). The role installs the local fact `/etc/ansible/facts.d/hm_backup.fact`,
so every fact gathering returns `ansible_local.hm_backup`: `{tool, last_success, max_age_hours, marker}`; the
compliance report calls a backup stale when `last_success` is older than `max_age_hours` or missing. The role
reports a stale or missing backup too, without failing.

## Safety

- The role never runs a backup and never deletes one beyond the retention asked for; an empty retention prunes
  nothing.
- A new repository is created only when the tool says it does not exist (`restic cat config`, `borg info`); one
  with another password fails instead of being created again.
- borg over SSH: `BatchMode=yes` and `StrictHostKeyChecking=accept-new` (the first connection records the host
  key).
- pbs: the client needs only `DatastoreBackup` on its namespace; a token that may prune is a finding of the
  security audit (`pbs-datastore-*`).

## OS families

Debian, Ubuntu, EL (restic and borgbackup from EPEL), openSUSE, Alpine (cron), Arch. `proxmox-backup-client`:
Debian (Proxmox's pbs-client repository) and Proxmox VE nodes, which have it; elsewhere install it by hand.

## Testing

`molecule test` sets up restic with a local repository, checks idempotence and `--check`, runs one backup and
verifies the snapshot, the settings file's mode, the marker, the timer and `ansible_local.hm_backup`.
