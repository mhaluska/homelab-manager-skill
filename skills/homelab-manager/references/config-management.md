# Configuration management (Linux)

The desired state of the Linux hosts lives in the repo as data; the `hm_*` roles apply it through
`playbooks/config.yml`, a check-mode run reports compliance, and `ansible/ownership.yml` says which setting classes
the skill manages and which another tool (Rudder, Puppet, …) still does. GitHub issue #249.

## Classes and roles

17 setting classes, applied in this order, each by its role `ansible/roles/hm_<class>/` (its README lists the
variables, examples, the audit findings it fixes and its risky operations):

| Class | Role | What | Risky |
|---|---|---|---|
| users | [hm_users](../assets/repo-template/ansible/roles/hm_users/README.md) | users, groups, sudo rules, `authorized_keys`, root SSH policy | sudo, key removal |
| packages | [hm_packages](../assets/repo-template/ansible/roles/hm_packages/README.md) | packages present/absent/pinned, repositories and keys, bootstrap packages (`epel-release`), package manager settings (`fastestmirror`) | removal |
| services | [hm_services](../assets/repo-template/ansible/roles/hm_services/README.md) | services, systemd units and timers, cron | |
| time | [hm_time](../assets/repo-template/ansible/roles/hm_time/README.md) | NTP servers (chrony), timezone, hardware clock in UTC (`hm_time_rtc_utc`, off by default) | |
| resolver | [hm_resolver](../assets/repo-template/ansible/roles/hm_resolver/README.md) | DNS resolver, search domains, hosts file | |
| kernel | [hm_kernel](../assets/repo-template/ansible/roles/hm_kernel/README.md) | sysctl, kernel modules, limits | |
| locale | [hm_locale](../assets/repo-template/ansible/roles/hm_locale/README.md) | locale | |
| logging | [hm_logging](../assets/repo-template/ansible/roles/hm_logging/README.md) | journald, forwarding, logrotate | |
| autoupdates | [hm_autoupdates](../assets/repo-template/ansible/roles/hm_autoupdates/README.md) | unattended-upgrades / dnf-automatic policy | |
| files | [hm_files](../assets/repo-template/ansible/roles/hm_files/README.md) | managed files (with validation), directories | |
| firewall | [hm_firewall](../assets/repo-template/ansible/roles/hm_firewall/README.md) | nftables, firewalld or ufw | yes |
| fail2ban | [hm_fail2ban](../assets/repo-template/ansible/roles/hm_fail2ban/README.md) | fail2ban jails | |
| hardening | [hm_hardening](../assets/repo-template/ansible/roles/hm_hardening/README.md) | `devsec.hardening` os and ssh (sshd, PAM) | yes |
| certificates | [hm_certificates](../assets/repo-template/ansible/roles/hm_certificates/README.md) | internal CA trust, ACME | |
| mac | [hm_mac](../assets/repo-template/ansible/roles/hm_mac/README.md) | SELinux state and booleans, AppArmor profiles | yes |
| storage | [hm_storage](../assets/repo-template/ansible/roles/hm_storage/README.md) | mounts (NFS/SMB), swap, LVM, filesystems | yes |
| backup | [hm_backup](../assets/repo-template/ansible/roles/hm_backup/README.md) | restic, borg or PBS client: repositories, schedule, retention | |

In the homelab repo the READMEs are `ansible/roles/hm_<class>/README.md`. Every variable is `hm_<class>_*`, every
default is empty, and an empty value changes nothing. Roles are idempotent (a second run changes nothing) and
check-mode safe; OS family branches: Debian/Ubuntu, EL, SUSE, Alpine, Arch.
Collections: `community.crypto` and `devsec.hardening` are in `requirements.yml`
(`ansible-galaxy collection install -r requirements.yml -p collections` after an update).

## Data

Variables go in the managed inventory, merged in this order (later wins):
`group_vars/all.yml` → `group_vars/site_<name>.yml` → `group_vars/os_<family>.yml` → `host_vars/<host>.yml`.
`config.yml` puts each host in `os_debian`, `os_redhat`, `os_suse`, `os_alpine` or `os_archlinux` from its facts;
`hosts.yml` declares those groups with `ansible_group_priority: 10`, so they win over `site_<name>` and other
top-level groups. A child group (`debian`, `el8` under `linux`) is deeper and wins over both: Ansible's own rule.
Ansible replaces lists and mappings, it doesn't merge them: a host that needs one more package repeats the
group's list in its host_vars (some roles add an `_extra` variable for that, see their README), or the list
comes in parts: `config.yml` adds every `hm_<var>__<part>` list to `hm_<var>` (after its own value, parts in name
order, duplicates dropped), so `hm_packages_present__base` in `group_vars/rocky9.yml` and
`hm_packages_present__backup` in `group_vars/backup.yml` both apply to a host in both groups.
A mapping such as `hm_packages_manager_options` has no parts and is replaced as a whole (later wins), so set
it in one group (EL hosts: `fastestmirror: "True"` in `os_redhat`) and put `epel-release` in
`hm_packages_bootstrap` of an EL-only group, since `os_redhat` covers Fedora too.
Secrets (backup repository passwords) never go in the data: the role reads the environment variable
`with_secrets.py` fills (`hm_backup_password_env`), and the run goes under `with_secrets.py <names> --`.

## Ownership

`ansible/ownership.yml` (template comments explain it): per `default`, `sites` (by site name; hosts in no site
group: `default`), `groups` and `hosts`, each class (or `all`) is `skill`, `none` or the name of another tool.
Later sections win; two groups of one host that disagree are an error (settle it under `hosts`). A class nobody
mentions is `none`, so a new repo changes nothing until the user hands classes to the skill.
- `config.yml` runs a role only where its class resolves to `skill` (`hm_owned_classes`, from the `hm_ownership`
  role). `--tags firewall` on a host where Rudder owns `firewall` fails there; `-e hm_owned_classes=…` fails too.
- Handing a class to the skill is a commit to ownership.yml; for a class another tool manages, follow Migration.
- `enforce: [classes]`: what a scheduled run may apply without asking (Enforcement); risky classes never.

## Plan and apply

```bash
python3 $HM/scripts/config_plan.py [--target GROUP] [-l HOST] [--tags users,time]   # check mode: plan + compliance
ansible-playbook ansible/playbooks/config.yml -l <host> [--tags <class>]                     # one host first (approval)
ansible-playbook ansible/playbooks/config.yml [--tags <class>] -e config_serial=2           # then the rest in batches
```
`config_plan.py` prints hosts × classes with what each would change (task, loop items, files from the diff), risky
classes marked, the classes another tool owns, errors and unreachable hosts, and the rollout command. Show it to
the user; risky classes need an explicit yes. Handlers validate before a reload (`sshd -t`, `visudo -cf`, `nft -c`)
and the firewall always allows SSH from `hm_firewall_management_sources`; still apply sshd and firewall changes to
one host first and test a new SSH connection before the rest. Exit 0 compliant, 1 changes
or errors, 4 unreachable or Ansible did not run. After the apply, `config_plan.py -l <host>` again: compliant.
"Fix finding X" from the security audit: the report names the class and variable (`(config class users:
hm_users_root_ssh: prohibit-password)`); change the data, then plan as above. A finding the user accepted on a
host (`security_audit_accept`, `security_audit_accept_*`) is passed to `hm_hardening_exceptions`, so the hardening
role leaves that setting as it is.
sshd lines go to drop-ins in `sshd_config.d`; where `sshd_config` does not include it (EL8, or a file Rudder or
another tool replaced) `hm_hardening` writes them to the top of `sshd_config` instead, the plan shows that block, and
`hm_users` leaves `PermitRootLogin` alone (both say so in the run). On OpenSSH 8.2+ either restore the
distribution's `sshd_config` or, with the user's yes, set `hm_hardening_sshd_include: true`: it adds the `Include`
(checked with `sshd -t`), and the drop-ins already on the host start to apply, so the plan lists them first.

## Compliance

Every `config_plan.py` run updates `discovery/compliance.json` (`--no-write`: not): per host its site, status
(`compliant`, `drifted`, `error`, `unreachable`), `last_success` (the last run that reached it without an error),
and per class owner, status, the pending changes or errors and the class's `last_success`. A run limited by `-l`
or `--tags` updates only those hosts and classes. Also per host:
- `state_changes`: packages added, removed or changed and services whose state changed since the run before,
  i.e. outside Ansible (the full snapshots stay on this Mac, `~/.local/state/homelab-manager/config-state-*.json`).
  A managed file changed by hand shows as a drifted class (check mode diffs it): file integrity of managed files.
- `backup`: the `hm_backup` marker `/var/lib/hm-backup/last-success`; stale after
  `config_management.backup_max_age_hours` (48) or when missing.
`config_plan.py --status` prints it; `drift_report.py` has a "Configuration (compliance)" section and OVERVIEW.md
counts drifted, failing, unreachable and backup-stale hosts among its warnings.

## Enforcement

Scheduled runs use the launchd job of `scheduled_check.py` (references/discovery.md):
`scheduled_check.py install --time 07:40 --config-check` adds a daily check-mode run (`config_plan.py`) before the
overview, so drift shows in the notification. It needs the admin key in the Mac's SSH agent from the keychain
(`ssh-add --apple-use-keychain`), or an `IdentityFile` in `~/.ssh/config` with its passphrase in the keychain
(`UseKeychain yes`), and passwordless sudo on the hosts; otherwise hosts show as unreachable or
failing. `--enforce` (with `--config-check`) then applies the classes under `enforce:` in ownership.yml on the hosts
where they drifted and notifies what it changed; off by default, never a risky class. Both are approval items and
recorded in the job (`scheduled_check.py status` shows them).

## Migration

From Rudder (API with a read-only account: Administration → API accounts, read-only; secret
`rudder-ro: {service: homelab/rudder-ro, kind: env, env: RUDDER_RO_TOKEN}`, `config_management.rudder.url`):
1. `with_secrets.py rudder-ro -- python3 $HM/scripts/cm_migrate.py rudder read` → `discovery/rudder.json`.
2. `cm_migrate.py rudder map` → drafts in `ansible/migration/rudder/`, nothing in the inventory changes:
   - `group_vars/<group>.yml`: a value goes once to the inventory group whose Rudder hosts are exactly the hosts
     that share it (Linux groups only; the one with the fewest other hosts). A list comes in parts, one per
     directive (`hm_packages_present__centos9_base_packages`, see Data), so the base packages of an OS and the
     backup packages of a backup rule live side by side. Hosts no group matches but one Rudder rule targets get a
     new group named after the rule (`inventory-groups.yml`); a single host and values that would meet on a host
     through two groups stay in `host_vars/<host>.yml`. A group's header names the hosts Rudder does not manage:
     nothing changes there while ownership.yml gives their classes to nobody.
   - Known techniques become variables: packages, users, SSH keys, sudo, NTP/time zone, DNS, services, sshd
     (`hm_hardening_fix`, `hm_users_root_ssh`, `hm_hardening_sshd_settings` for values that differ from OpenSSH's
     defaults; Rudder writes a value for every option, so OpenSSH's defaults and the options the distribution sets
     on purpose, such as EL's `SyslogFacility AUTHPRIV`, are not carried over), file content by path (CA certificates → `hm_certificates_ca_trust`, `/etc/locale.conf` →
     `hm_locale_lang`, other files → `hm_files`), `/etc/localtime` → `hm_time_timezone`, the MOTD →
     `templates/<name>.j2` (Rudder's variables as facts; its own policy-server lines left out).
   - Never carried over: Rudder's agent package and repository files, and variable-only directives
     (`genericCommandVariableDefinition`).
   - `unmapped.md`: what to map by hand (variable names differ between Rudder releases: anything not recognised is
     listed, never guessed), what to check (sshd values left to OpenSSH or the distribution, hosts whose
     `sshd_config` lacks the `Include` of `sshd_config.d`, renamed CA files, MOTD variables), the full files to turn into overrides, what is not carried over and the new groups.
   - `ownership-excerpt.yml`: those classes stay `rudder`.
   Review with the user, move the data into the inventory, the templates into `ansible/playbooks/templates/` (where
   Ansible looks for `hm_files` `template:` sources, next to `config.yml`) and the excerpt into ownership.yml, commit.
   **Full files become overrides.** Old Rudder setups replace whole files (`/etc/vimrc`, `/etc/vim/vimrc`,
   `/etc/sysconfig/sshd`) from before the distribution read an override. Don't port them 1:1:
   `cm_migrate.py rudder dropins [--host H]` reads the stock file on one host per OS (over SSH: the package is
   downloaded to a temporary directory and removed, nothing is installed; EL needs `dnf download`, i.e.
   dnf-plugins-core, and cpio) and drafts `dropins/<file>--<os>.yml`: an `hm_files__<part>` entry for the override
   (`/etc/vimrc.local`, `/etc/vim/vimrc.local`) with the statements of Rudder's file the stock file lacks (blocks
   such as `if`/`endif` stay whole), and the stock statements Rudder's file dropped, for the user to decide. A file
   with no override (`/etc/sysconfig/sshd`) goes back to the stock file and keeps nothing of Rudder's copy: the
   distribution's values are the target (Rudder's `CRYPTO_POLICY=` took sshd out of the crypto policy on EL8). Review it (a block that
   differs a little is copied whole), move it to the group_vars of those hosts.
3. `config_plan.py --parity -l <hosts>`: check mode over the skill's and Rudder's classes; then
   `cm_migrate.py rudder parity`: per host and class Rudder's compliance and the skill's check. Every line must say
   ready (Rudder at 100 % and the skill compliant); a mismatch means the data differs from what Rudder enforces.
   Rudder's side is the compliance per directive (`rudder read` asks for level 3; a directive that reaches a node
   through two rules counts with the lower value). A node without per-directive data (an older `rudder.json`,
   which parity asks to read again) falls back to the node's value: at 100 % every directive on it is
   compliant ("Rudder 100 % (node; per-directive data not available)"); below 100 % the shortfall can't be put on a
   class, so the host is not ready. Cross-check on the host: `rudder agent run` lists one line per check; every
   line `compliant` and none `repaired` or `error` means Rudder is at 100 % there. After the exclusion (handover
   step 2) only Rudder's own system checks remain in that list, which shows no rule targets the host any more.
4. `cm_migrate.py rudder handover --host <h> [--class <c>]` prints the batch's steps, each with approval: take the
   hosts out of Rudder's rules (`rudder exclude`, below), set the classes to `skill` in ownership.yml, put the full
   files back to the package's version (kept as `<file>.rudder`; the override comes with the apply), plan (no
   changes but the agreed ones), apply, and when Rudder manages nothing more on a host, `rudder decommission`. A
   few hosts per batch. The exclusion takes a host out of every rule, so hand over all its Rudder classes in one
   batch; for a part of them, set only those directives to audit and then disable them in the web interface.
   A batch whose hosts hand over different classes (EL with `locale`, Debian without) gets the ownership, plan and
   apply steps once per group of hosts with the same classes: `--tags` refuses a class a host doesn't own (#311).

Writing to Rudder needs a second API account (Administration → API accounts) whose token may change groups, rules
and nodes; where the Rudder release offers fine-grained API access, give it only those (read everything; write
groups, rules and nodes). Secret `rudder-rw: {service: homelab/rudder-rw, kind: env, env: RUDDER_RW_TOKEN}`,
`check_env.py --store rudder-rw`. Both commands are dry runs unless `--apply` (or `--undo`); a dry run reads
Rudder fresh with `rudder-ro` and prints every change; the write runs under `with_secrets.py rudder-rw --`, with
the user's yes (the guard asks):
- `cm_migrate.py rudder exclude --host H [--host H ...] [--apply | --undo]` (handover step 2): the hosts' nodes
  go into one static group, `config_management.rudder.exclusion_group` (default `hm-skill-managed`): created if
  missing, otherwise only extended, its other members kept. Rudder evaluates a static group's query only on a
  reload, so the group is reloaded and its members must be exactly the expected ones, or the run stops before any
  rule changes. Then every enabled, non-system rule that still targets a batch node gets the group in its
  exclude targets (a plain target list becomes include/exclude); a target shape the script doesn't know is listed
  to do by hand, never guessed. System rules stay, so the agent keeps reporting until the decommission. A fresh
  read checks that no batch node is left in such a rule; then `rudder agent run` on a host lists only Rudder's
  system checks. Refused: hosts without a node, the policy server or a relay, a dynamic or duplicate exclusion
  group, and Rudder with change requests on (the writes would wait as pending requests). Rollback: `--undo` takes
  the hosts out of the group again (same reload and check); the exclusions in the rules stay, harmless.
- `cm_migrate.py rudder decommission --host H [--host H ...] [--apply]` (handover step 6): refuses a host with a
  class that ownership.yml doesn't give to `skill` (also any class `rudder map` found for it), a node still in an
  enabled rule, or the policy server. Then per host `playbooks/rudder-decommission.yml` (in `--check` for the dry
  run): it stops unless the node UUID on the host (`/opt/rudder/etc/uuid.hive`) is the API's, removes
  `rudder-agent` (Debian: purged), Rudder's repository file and signing key (apt keyring or RPM key),
  `/opt/rudder`, `/var/rudder`, `/var/backups/rudder`, `/var/log/rudder` and the cron file, then
  `systemctl daemon-reload` and `reset-failed`. The agent goes first, so it can't send another inventory and come
  back as a pending node; then the node is deleted (`DELETE /nodes/<id>`) and the node list must no longer show
  it. No rollback after the apply: reinstall the agent and accept the node again in Rudder.

Other tools (Puppet, Salt, Chef, CFEngine): no reader; the same steps by hand. List what the tool manages per host
(`puppet resource`, the catalog, `salt-call state.show_top` / `pillar.items`, `knife node show -r`, CFEngine
promises), map each resource to a class and its variables using the table above, write the data with the current
values, set the classes to the tool's name in ownership.yml, run `config_plan.py --parity` until those classes are
compliant, then stop the tool's management of them (approval), hand them to `skill`, and finally uninstall its
agent per batch (`puppet-agent`, `salt-minion`, `chef-client`, `cfengine-community`) and remove its cron and
repository files.

## Testing

`.github/validate_template.sh` syntax-checks `config.yml` and runs ansible-lint (production profile) on it and the
`hm_*` roles. Each role ships `molecule/default/` (converge with sample data, idempotence, verify); the plugin's CI
(`.github/workflows/molecule.yml`, Linux runners with Docker) runs it on Debian 12/13, Ubuntu 24.04 and Rocky 9,
with Rocky 10, Alpine, openSUSE and Arch as experimental. Nothing of this is needed on the user's Mac.
