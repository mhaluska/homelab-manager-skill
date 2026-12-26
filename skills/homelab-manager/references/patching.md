# Patching and updates

## "Find systems missing security updates" (read-only)

```bash
ansible-playbook ansible/playbooks/check-updates.yml               # Linux, Windows, QNAP (from the repository root)
ansible-playbook ansible/playbooks/check-updates.yml -e target=rocky   # subset (prefer this to -l; both write)
```
`target` scopes every play: Linux checks skip its windows/appliances/qnap hosts, Windows and QNAP checks run only on
its windows/qnap hosts (`-e windows_target=…` / `-e qnap_target=…` override that). A host list works with
commas or colons (`-e target=hostA,hostB`). Merges into
`discovery/updates.json`: a subset run updates only its hosts, the others keep their last result; check each
host's `collected_at` before calling it current. Report a table: host, OS, security updates, total, reboot
pending (with `reboot_reasons`), services to restart (`restart_pending`), `low_space`. Sort by security count.
A reboot is due when a newer kernel than the running one is installed (plain Debian has no
`/var/run/reboot-required`), `needs-restarting -r` says so (EL) or the flag file exists. `restart_pending` lists
services whose processes still map deleted binaries or libraries: they run the old (maybe vulnerable) code.
A host that failed or was unreachable gets `error` (the failing step and reason) and `last_ok_at` instead of
counts; the play's last task lists them. They are findings too: report them in the table. Commit the JSON.
`rtc_local_time` marks a KVM guest whose hardware clock is read as local time: it boots with a wrong time until NTP
corrects it. Information, not a security finding: offer `hm_time_rtc_utc: true` (role hm_time).
`zfs_upgrade` (Proxmox nodes) names pools with features left to enable: optional information too ("ZFS pool upgrades").
QNAP NAS entries carry `firmware` and `apps` instead of package counts (references/windows-appliances.md, QNAP NAS).
Windows entries carry `os` (the edition, e.g. Windows Server 2022 Datacenter), `os_build`, `last_boot`,
`reboot_pending` (Windows' own flags, named in `reboot_pending_sources`; see Windows below) besides
`reboot_required` (the update search's), `updates` (title, `kb`,
`categories` of each pending update in SecurityUpdates, CriticalUpdates, UpdateRollups) and `other_categories`:
updates the search left out only for their category, e.g. Defender's Definition Updates. They don't count in
`pending`; name them in the report. The play output lists both per host. A Windows host has no `security-audit.yml`
run: check-updates.yml is its read-only rescan.
Synology and TrueNAS are not in check-updates.yml: `synology_api.py info` and `truenas_api.py info` read the offered
DSM or TrueNAS version (TrueNAS also its apps' updates) over their APIs; OVERVIEW.md shows them on the NAS's row and
`audit` turns them into findings (references/windows-appliances.md).

## "Patch all Linux servers"

1. Fresh `check-updates.yml` → who actually needs patches. Skip hosts with nothing pending.
2. Group the targets:
   - **Independent hosts** — in parallel batches of `ansible.patch_serial` (homelab.yaml; new repos 5,
     unset = 1); `-e patch_serial=<n|n%>` overrides it for one run. The playbook forces 1 (and refuses a
     larger `-e patch_serial`) for cluster members, `patch_requires_approval` hosts and runs with hooks.
     Batches run in lockstep: every task waits for all hosts of the batch, and the next batch for its slowest
     host, so the first failure stops the run (Ansible's `free` strategy would drop that, so it isn't used).
     With batches larger than one host the playbook orders the targets by OS family (inventory order within a
     family, the first target's family first), so a batch doesn't run the RHEL and then the Debian update.
   - **Cluster groups** (`clusters:` in homelab.yaml, plus anything obviously clustered:
     k8s, etcd, Galera/Patroni, Proxmox nodes) — separate run per cluster, `serial: 1`,
     with that cluster's `pre_hook`/`post_hook` from `homelab.yaml` (drain/uncordon, maintenance mode):
     `-e target=k8s_workers -e pre_hook=playbooks/hooks/k8s-drain.yml -e post_hook=playbooks/hooks/k8s-uncordon.yml
     -e health_check=playbooks/hooks/k8s-health.yml`. The health check (on this Mac, read-only) waits until the node is
     Ready and uncordoned, every node is Ready and no pod is Pending (`k8s_pending_ignore`: regexes on
     `<namespace>/<name>` for pods that stay Pending for their own reasons), else the roll stops there.
     Hook paths are relative to `ansible/`. Hooks run on this Mac without sudo (`kubectl` with the
     user's kubeconfig); check `kubectl get nodes` works and node names match inventory names
     (or set `k8s_node_name`) before starting. Keep a full update from upgrading Kubernetes:
     set `patch_exclude: [kubelet, kubeadm, kubectl]` in that group's `group_vars/<group>.yml`
     (the playbook excludes them on dnf and holds them on apt). Never set it as a play var or
     with `-e` scoped wrongly — play vars override group_vars.
     Other clusters (keepalived/VRRP proxies, DNS pairs, DB replicas) pass their entry's settings the same way:
     `-e reboot=always -e health_check=playbooks/hooks/vrrp-health.yml -e order=vip_holder_last -e vip=<ip>`
     (plus `-e snapshot=true` for Proxmox guests). The node holding the VIP goes last, so the VIP moves once;
     after each node the health check (services, optional containers not restart-looping, exactly one VIP
     holder, the VIP answering from this Mac) must pass, or the roll stops there. A cluster without a
     ready-made check: write `playbooks/hooks/<name>-health.yml` like vrrp-health.yml (retry, then fail).
   - **Proxmox nodes** — never via this playbook (it refuses hosts with `patch_requires_approval`):
     use "Patch Proxmox nodes" below, one node at a time, each node an explicit approval.
   - **Critical singletons** the user cares about (DNS, the Git server, the gateway): ask
     whether to include them, and patch them last.
3. Plan for the user: the batch size (state it: the batch can't change mid-run without interrupting the
   package manager), security-only or full, reboot policy.
   Reboots default **off** (`reboot=never`; `if_required` reboots when needed, `always` every host — old
   name `allow_reboot=true` = `if_required`); the run reports `reboot_pending` with the reason and
   `restart_pending`. Offer `-e restart_services=true` (restarts those services, except dbus and logind, when
   the host isn't rebooted anyway): no reboot needed, but each service restarts briefly. A user who wants no host
   left on old code sets `ansible.reboot_on_stale_services: true` (or `-e reboot_on_stale_services=true`):
   `reboot=if_required` then also reboots a host whose services still run replaced code after that restart
   (with `restart_services=true` only dbus/logind are left; without it any stale service counts). Each host's
   result line says why it rebooted: the kernel, `needs-restarting`, the flag file, stale services or `always`.
   Offer a pre-patch snapshot (`-e snapshot=true -e hm_scripts=$HM/scripts`): a disk-only snapshot
   `prepatch-YYYYMMDD` (the date without dashes, e.g. `prepatch-20261201`; each host's result line names it) of
   each host right before its update. Proxmox guests: `pve_snapshot.py` (guest = inventory short name or host var
   `proxmox_vmid`; needs snapshot-capable storage and the provisioning token; a host in a `site_<name>` group uses
   that site's Proxmox). One site at a time: `-e target='site_offsite:&linux'`. Hosts with
   the host var `lxd_host`: `lxd_snapshot.py` (see "LXD/Incus instances" below). Before anything else the run
   checks every target (`pve_snapshot.py check` / `lxd_snapshot.py check`, read-only, also by hand) and refuses
   with the list of hosts that can't be snapshotted: not a Proxmox guest and no `lxd_host`, a container with a
   bind or device mount point, a disk on storage without snapshots, an LXD host without the opt-in, or a `dir`
   pool too full for the copy. Leave them out of the target, or with the user's yes for exactly those hosts
   add `-e snapshot_missing=skip` (patched without a snapshot). Tell the user what the LXD snapshots won't
   contain (the run prints it: bind-mounted data, custom volumes).
   Clean-up: after the reboot (or when there is none) the run autoremoves packages nothing needs, so the old
   kernel goes too (`-e autoremove=false` skips it). It simulates it first and skips it on a host (reported as
   `autoremove skipped`, not a failure) when it would remove a package matching `autoremove_protect`
   (authentication, NSS/PAM, sudo, SSH, systemd, networking; default list in `playbooks/vars/patch-lists.yml`,
   replaced by `autoremove_protect` in group_vars), the package of Ansible's own Python (found on each host:
   EL8's `python3.12`) or more than `autoremove_max` (20) packages:
   a removed `freeipa-client` leaves SSSD autoremovable, and removing it locks out an IPA `ansible_user`.
   `-devel`/`-dev`/`-headers`/`-doc` packages never count as protected. The skip message ends with
   `-e autoremove_allow=<names>` (exact names, this run only): after the user has looked at them (e.g.
   `dbus-glib`, `systemd-boot-unsigned` left by an EL upgrade), run again with it; Ansible's Python is never allowed.
   Free space: before anything is snapshotted or patched the run checks every target for `patch_min_free_mb`
   (500) free on `/` and `/var` and `patch_min_free_boot_mb` (100) on a separate `/boot`, and refuses with the
   list (a full disk mid-batch leaves the batch's other hosts updated but not rebooted or checked).
   check-updates shows `free_mb` and `low_space`: offer `-e clean_cache=true` (cleans the package cache on
   those hosts first) or ask the user to free space. A run stopped part-way can be repeated with the same
   `-e snapshot=true`: a guest that already has that day's `prepatch-YYYYMMDD` snapshot keeps it.
   Before patching, review check-updates' `autoremove_protected` (and `autoremove_packages`): show the user
   any host that has some, and leave it to them (a package to mark manual with `apt-mark manual` /
   `dnf mark install`, or a removal they want). A cleanup by hand never removes the interpreter Ansible uses.
   On RHEL the lists are what `dnf autoremove` removes; `autoremove_kept` has what dnf reports unneeded but keeps
   (its `protected_packages`, such as EL9's `grub2-tools-minimal`, and what they need): nothing to do, or
   `dnf mark install` to take them off the list. check-updates also shows `config_leftovers`; offer `-e purge=true` only when the
   user wants the configuration of removed Debian packages gone as well.
4. Approval (the guard asks for any patch run outside `--check`).
5. Run: `ansible-playbook ansible/playbooks/patch-linux.yml -e target=<group> [-e security_only=true]`.
   Windows, appliances and qnap hosts in the target are left out (as in the `dist-upgrade-*.yml` playbooks).
   The playbook stops on the first failure (`max_fail_percentage: 0`) and checks failed
   systemd units and `health_services` after each host. A unit counts only when it failed after the update
   and not before; in LXC guests kernel-module and kernel-filesystem units that fail on every boot don't
   count. A oneshot named as new may still be such a unit: check `journalctl -b -u <unit>`, and only if the
   update did not cause it, add it to `failed_units_ignore` (group_vars) with the user's yes. For one run only:
   `-e failed_units_accept=<unit>,<unit>` (the check is `tasks/failed-units.yml`, shared with Proxmox nodes).
   Those container units still leave systemd `degraded`: the result lists the ones it knows ("known container
   failures": unprivileged kernel mounts and `rpc_pipefs`, `chronyd` that can't set the clock, `auth-rpcgss-module`
   with nfs-utils when the node has `auth_rpcgss` loaded) and `-e lxc_mask_known=true` masks them, with the user's yes (`files/lxc-known-failures.sh`; also run by
   `lxc-baseline.yml` and EL upgrades' `el_cleanup`). Without the module on the node it only says to load it there.
   After a reboot it first waits for the boot to finish, and a `health_services` unit still `activating`
   gets time to come up: both up to `health_timeout` seconds (default 300, group_vars or `-e`). Raise it
   for services that start slower (FreeIPA takes 1–2 minutes); a unit that ends `failed` fails at once.
   Docker/Podman containers that ran before must run again; Docker containers that stay down get one restart
   of containerd and then Docker (needed after a containerd upgrade), else the host fails with each
   container's state and error. A Compose container (its `com.docker.compose.project*` labels) without a
   restart policy doesn't come back after a reboot: the failure names its project and directory and the fix,
   `cd <dir> && docker compose up -d` now (with `-f`/`-p` when the project uses other files or another name),
   `restart: unless-stopped` in the compose file for the next reboot, or `-e patch_compose_up=true`. That
   opt-in (default off; host/group var or `-e`, with the user's yes) runs
   `docker compose --project-directory <dir> -f <file>… -p <project> up -d --no-build` once per project of the
   containers still down, then checks them again; the result line says `compose projects started: …`. Off by
   default because `up -d` also recreates containers whose compose file or image changed since they were
   started, which is more than putting back what ran. Compose v2 only (`docker compose`); a missing plugin or a
   project directory that no longer exists is named in the failure. Not run in `--check`.
   The run stops at the first failure, so later batches never start: the end of the run (the `hm_timing`
   callback) lists those hosts; once the cause is fixed, run them with the same command and `--limit <hosts>`.
   Slow shutdowns: the reboot gets `reboot_timeout` seconds for shutdown and boot together (host/group var,
   default 900). A host past it fails the run, and the rest of its batch loses its checks. Single-node
   Kubernetes (k0s, k3s, microk8s) is the known case: pods keep `/var/lib/<k8s>` busy, and systemd waits for them
   until its own timeout. Give such a host `pre_reboot_command` (host var, a shell command run with sudo right
   before the reboot, e.g. `k0s stop`, `k3s-killall.sh`, `microk8s stop`) so it shuts down clean and fast, and
   raise `reboot_timeout` if it still needs longer. It runs only when the host really reboots; a failure stops
   the run before the reboot. A host that stays slow: patch it in its own run (`--limit`), not in a batch.
   A host with a CI runner is updated and reboots only once no job runs ("CI runners" below).
   Proxmox LXC guests: an in-guest reboot can leave the container stopped. Pass `-e hm_scripts=$HM/scripts`
   with any reboot: after `lxc_reboot_timeout` (300 s) the run starts a stopped container once through the API
   (`pve_guest.py start`, provisioning token) and reports it, instead of failing after 900 s.
6. Reboots: a separate, approved run with `-e reboot=if_required` (or the cluster's `reboot`), one cluster member at a
   time (`serial: 1` is the default; never raise it for cluster groups). Wait for health
   checks to pass before the next host — the playbook does this.
7. Re-run `check-updates.yml` to verify, commit `discovery/updates.json`, report. A site with a security audit
   (`docs/security-audit[-<site>].md`): refresh it in the same commit — `security_audit.py --site <site> --report
   --no-proxmox` (its `security-updates` and `reboot-required` come from updates.json: no `security-audit.yml` run
   needed) and a Follow-up line in the report (hosts patched, what is gone). OVERVIEW.md flags an audit that is
   behind the update check. Where the time went: every
   Ansible run of a minute or more ends with a TIMING summary (`ansible/callback_plugins/hm_timing.py`), one
   line per host: batch, start-end, busy (its own tasks) and idle (waiting for the rest of its batch), and its
   slowest steps. A host whose long update or reboot left its batch idle is the one to patch in its own run, or
   to fix (`pre_reboot_command`, a slow service); report the run's total and such hosts.
   An EL host whose update step takes minutes for a few packages usually got a slow mirror first: set
   `hm_packages_manager_options: {fastestmirror: "True"}` for EL hosts (`config.yml`, class `packages`).
8. Snapshots: once the hosts are verified, offer to remove them — they grow with every write and slow the
   guest's storage: `pve_snapshot.py list <guests>`, then `pve_snapshot.py delete <guests> --name prepatch-YYYYMMDD`
   (the user's yes; the guard asks). A failed update: `pve_snapshot.py rollback <guest> --name …` (the user's yes;
   the changes since are lost; a guest that was running is started again and its final status printed,
   `--no-start` leaves it stopped). LXD/Incus hosts: the same with
   `lxd_snapshot.py list|delete|restore`. Old snapshots left from earlier runs:
   `pve_snapshot.py prune <guests> --older-than 30 --dry-run` lists the `prepatch-*` ones older than 30 days;
   without `--dry-run` it deletes them (the user's yes). `--dry-run` also previews create, delete and rollback.
   A create or delete over several guests goes on after one fails and lists the failures at the end.

### CI runners

A reboot kills the jobs a CI runner on the host runs, and so does an upgrade of Docker, containerd or the runner,
which restarts them. So patch-linux.yml waits until no job runs, then stops the idle runner service so that it takes
no new one (`tasks/ci-jobs.yml`, `tasks/ci-jobs.sh`; not in `--check`): before the update on a host with a runner and
updates to install, and right before a reboot (and `pre_reboot_command`). The boot starts the runner again; without a
reboot, or when the update fails, the run does. patch-proxmox-node.yml does the same for the guests that go down with
the node: **stop**, **keep**, and containers that are migrated (a restart; asked again before they go back).
Live-migrated VMs aren't affected.
- Seen: GitLab jobs of the Docker executor (container names) and of the shell and custom executors (child
  processes of `gitlab-runner run`), GitHub Actions (`Runner.Worker`), Forgejo and Gitea (`FORGEJO-`/
  `GITEA-ACTIONS-TASK-…` containers, or child processes of the daemon). Only GitLab runners were tried on real
  hosts; the rest follows the runners' sources. Not seen: jobs a GitLab runner only controls from the host (ssh,
  kubernetes and autoscaling executors) and containers of a rootless Podman: check those by hand.
- A GitLab runner can work without a visible job: it pulls a job's images before the first container exists, and
  sends the result after the last one is gone. So it is asked to finish first (`SIGQUIT`: current jobs, no new ones) and
  counts as a job ("GitLab runner still finishing its work") until it has exited. If the run gives up meanwhile, the
  runner ends its job and systemd starts it again (`Restart=always`, as GitLab's package sets it up; without it, the
  runner is only stopped). Other runners are judged by the visible jobs alone.
- `-e ci_jobs_timeout=<seconds>` (default 1800): when it passes, the run fails before anything goes down and names
  the jobs; the runners it had stopped, also on the batch's other hosts, are started again. Tell the user, and
  run again later. A runner that is never idle: pause it in GitLab or Gitea first. `-e ci_jobs=ignore` goes on
  without looking and loses the jobs: only after the user's yes for exactly that.
- With `zabbix=true` patch-linux.yml's maintenance window is still open then (it ends by itself; the message has the
  command that closes it). At the wait before the reboot the host is already updated. The Proxmox run waits before it
  opens the window.
- Only an enabled systemd service is stopped. A runner in a container, or a service that is not enabled, keeps
  running and can take a job until the reboot: the run says so. A job of a runner other than GitLab's that starts in
  the moment between the last look and the stop is lost as well. An upgrade of the `gitlab-runner` package starts the
  runner again: a job it takes while the same run still upgrades Docker can be lost.
- Proxmox guests are matched to the inventory by `proxmox_vmid` or their name and asked over SSH from this Mac. The
  run lists the ones it did not check (not in the inventory, not Linux, unreachable) and goes on: name them to
  the user before a reboot run if one may be a runner. Containers that go back to the node wait up to the time
  limit too, but then go back anyway with a warning, so that the cluster isn't left half restored.
- A run that is interrupted or loses its connection between the stop and the reboot (or the end of the
  update) leaves the runner stopped until the next boot: `systemctl start <unit>` (the run printed its name).

Containers of CI jobs are not among those that must run again after patching: they end with their job.

### SSSD socket conflict

On Debian IPA clients `ipa-client-install` writes `services = nss, pam, ssh, sudo` into `/etc/sssd/sssd.conf`
while the sssd package enables the `sssd-*.socket` units. A responder on that line (and `pac`, which an IPA
domain implies) refuses to start socket-activated: its socket fails on every boot ("configured to be
socket-activated but it's still mentioned in the services' line"), and the host is `degraded`. SSSD itself works.
patch-linux.yml names such units as a known SSSD conflict when they show up as new failed units. They usually
failed before the run as well, so they aren't counted. Fix it one way only, with the user's yes, then
`systemctl reset-failed`:
- for IPA clients, disable the conflicting sockets (`systemctl disable --now sssd-<responder>.socket` for each
  failed one) and keep the `sssd.conf` that `ipa-client-install` wrote; or
- remove the `services` line and keep the sockets (socket activation), then restart `sssd`.
Doing both leaves no responder running: NSS/PAM lookups and IPA logins, sudo included, stop working.

Snapshots by hand ("snapshot web01 before I change it"): `pve_snapshot.py create <guest…> [--name …]`
(`lxd_snapshot.py create <host…>` for LXD/Incus instances); `list` and `check` are read-only.

### LXD/Incus instances

Containers (or VMs) on a plain LXD/Incus host or a QNAP NAS (Container Station's LXD) are snapshotted on that
host by `lxd_snapshot.py list|check|create|delete|restore <inventory host…> [--name N]`, over SSH with agent keys.
Set up once, each change with the user's yes:
1. The instance is in the managed inventory (its OS group, for patching) with host vars `lxd_host: <inventory
   name of the LXD/Incus host>`, and `lxd_instance` when its LXD name differs from the short host name
   (`lxd_project` for a non-default project). `lxc list` on the host shows the names.
2. The LXD/Incus host is in the inventory (`appliances` for a NAS) with `ansible_host`/`ansible_user`, and
   `lxd_snapshots: true`: appliances are read-only by default, this allows snapshots there and nothing else.
   `lxd_cli` when the client isn't found (`incus`, `lxc`, QNAP's `/share/*/.qpkg/container-station/bin/lxc`),
   `lxd_sudo: true` when the SSH user needs `sudo -n` for it.
3. `lxd_snapshot.py check <host>` (read-only) — the first run against a host also shows that its LXD answers
   `query`. Report its warnings: `dir` storage copies the whole root filesystem (slow, needs that much free
   space; it refuses when it can't fit), disk devices are not in the snapshot (bind-mounted data, custom
   volumes: back them up separately if the update touches them), scheduled snapshots on ZFS.
Restore (`restore <host> --name N`, the user's yes) restarts a running instance and loses its changes since. On
ZFS only the newest snapshot can be restored: it refuses while newer ones exist; deleting those first is a
separate yes. TrueNAS (its middleware manages Incus and its apps) has `truenas_api.py snapshot` instead (Appliances,
below); Synology (Docker only) is not covered: use its Snapshot Replication. A release upgrade of an instance: the next section (it snapshots with `lxd_snapshot.py`).

## Debian release upgrade (e.g. 11 → 12 → 13)

`playbooks/dist-upgrade-debian.yml`, one release per run, one host at a time. An end-of-life release (the security
audit's `os-eol-*` and `os-standard-ended-*` findings name them) first gets a plan the user agrees to: which hosts, in which order (a jump host or one with central authentication last),
when (the services on it are down during the upgrade and the reboot).
1. Pre-flight, read-only: `ansible-playbook ansible/playbooks/dist-upgrade-debian.yml -e target=<host>
   -e target_release=<next codename> -e hm_scripts=$HM/scripts --check`. It refuses a release that isn't the
   next one, Ubuntu, Proxmox nodes, short space (`dist_upgrade_min_free_mb`, default 2000 on / and /var),
   pending updates of the current release (patch-linux.yml first), `dpkg --audit` problems, held packages
   (`held_ok=true` keeps them held), a failing `sshd -t`, and foreign APT sources or pin files: third-party
   repositories, other releases (sid, testing), mirrors outside debian.org (list a local mirror or cache in
   `debian_mirrors`). For each foreign entry it shows whether its repository has the new release (it fetches
   `<uri>/dists/<suite>/InRelease` with apt's proxy; a suite naming the old release, path suites such as
   `bookworm/mongodb-org/7.0` included) and, for those that don't, the installed packages that stay on the
   old build. Show them to the user and agree on `foreign_sources`:
   - `upgrade` (usual choice): each entry whose repository has the new release is pointed at it, the others
     are switched off (`foreign_fallback=keep` leaves them), entries naming no release (`stable`, flat
     repositories) and pin files not naming the old release stay. A built-in known-repo map in
     `tasks/debian-sources.sh` follows repositories that moved: Raspberry Pi OS `archive.raspberrypi.org/debian`
     → `archive.raspberrypi.com/debian` from trixie on (still probed first).
   - `disable` switches all of them off for the upgrade; `keep` leaves them (only when each already has a
     repository for the new release).
   It also checks the known pitfalls of the new release (`tasks/release-pitfalls.sh`, a table per release,
   things the simulation can't see). trixie: settings in `/etc/sysctl.conf`, which trixie no longer reads, are
   listed and moved to `/etc/sysctl.d/99-local.conf` before the upgrade; Debian's `docker-compose` next to
   Docker's `docker-compose-plugin` (a file conflict that stops dpkg mid-upgrade) is refused unless
   `-e remove_conflicting=docker-compose` (it is removed before the upgrade, `docker compose` replaces it; the
   finding lists units, cron jobs and scripts still calling `docker-compose`: update them first).
   A host with no snapshot backend (bare metal, a Raspberry Pi) stops with that said: rollback means restoring
   the disk, so image the boot medium (or take a full backup) first, then `snapshot=false` with the user's yes.
2. The upgrade (the guard asks): the same command without `--check`, plus `-e foreign_sources=…` as agreed.
   It snapshots (`snapshot=false` only with the user's yes), backs up the APT, SSH, PAM/NSS, SSSD, Kerberos,
   sudo and sysctl configuration to `/root/hm-dist-upgrade-<release>-<date>.tar.gz`, records the values of the
   sysctl keys set in `/etc/sysctl.conf` and `/etc/sysctl.d`, and the packages installed only from foreign
   repositories, changes the foreign sources as agreed, rewrites the Debian sources
   (bookworm adds `non-free-firmware` where `non-free` was), simulates and stops, with the old sources put
   back, if the upgrade would remove a package matching `autoremove_protect` (removals the release makes by
   design, `hm_release_expected_removals` in `playbooks/vars/patch-lists.yml`, e.g. `polkitd-pkla` on trixie,
   don't count) or one of those foreign packages (an agent whose old build no longer installs: point its source
   at the new release, or `-e allow_remove=pkg,…` when the removal is intended), fixes the known pitfalls
   (`pitfalls_fixed`), then runs `upgrade
   --without-new-pkgs` and `full-upgrade` with `--force-confold` from `/root/hm-dist-upgrade.sh` in the
   transient unit `hm-dist-upgrade` (survives an sshd restart; needrestart suspended and the unit refuses a
   manual stop or restart, so nothing restarts it mid-dpkg; log `/var/log/hm-dist-upgrade.log`,
   `dist_upgrade_timeout` default 3600 s). The script is safe to run again: after a failure, fix the cause and
   run `sh /root/hm-dist-upgrade.sh` on the host (it finishes the interrupted dpkg run first).
   Then `dpkg --audit`, `sshd -t` before the reboot, the reboot (`reboot=false`: later), the new release,
   the sysctl values as before (a difference fails the run: a setting the release stopped reading),
   the systemd units against before (`units`: enabled ones now disabled or masked, running ones stopped, renamed or gone, newly enabled; `-e restore_units=true` enables and starts the ones only disabled now, else the result gives the `systemctl enable --now` line; `hm_units_expected`, `units_ignore` left out; GitHub issue #266), `health_services` and no new failed units; `ports_missing` names the unit of a port
   that no longer listens.
3. Report `review_config` (the maintainer's versions of changed configuration files, `*.dpkg-dist`: merge what
   matters; `*.dpkg-bak` / `*.dpkg-old`: a changed file the release dropped or replaced, check what it set),
   `autoremovable`, the upgraded and disabled sources, and `old_build` (foreign packages no source of
   the new release offers: they keep running on the old build). Re-enable a foreign source once it has a repository
   for the new release: change its suite, remove the `#hm-disabled ` prefix (one-line format) or the
   `#hm-disabled` and `Enabled: no` lines (deb822), and drop `.hm-disabled` from pin files; then `apt-get
   update`. Then `check-updates.yml`, patch-linux.yml for the autoremove, `zabbix-agent2.yml -l <host>` when the
   result's `zabbix_agent2` names it (the role set the host up: its HostMetadata follows the new release, through
   the autoregistration preview; references/monitoring.md), and the next release in a new run.
   Remove the snapshot after a good run (the user's yes).
Rollback: the snapshot (`pve_snapshot.py rollback` / `lxd_snapshot.py restore`, the user's yes). Ubuntu and
EL (Rocky, Alma): the next sections.

## Ubuntu release upgrade (e.g. 22.04 → 24.04)

`playbooks/dist-upgrade-ubuntu.yml` runs `do-release-upgrade`, one release per run, one host at a time; plan
the order and time with the user as for Debian. Ubuntu decides the next release: `target_release` must be the
one `do-release-upgrade -c` offers. With `Prompt=lts` (the default; the playbook sets it) that is the next LTS,
offered only from its first point release (24.04.1): before that, wait, don't force it with `-d`.
`allow_non_lts=true` (`Prompt=normal`) allows an interim release, only when the user wants one.
1. Pre-flight, read-only: `ansible-playbook ansible/playbooks/dist-upgrade-ubuntu.yml -e target=<host>
   -e target_release=<codename> -e hm_scripts=$HM/scripts --check`. It refuses Debian, Proxmox nodes, a missing
   `do-release-upgrade`, short space (`dist_upgrade_min_free_mb`, default 3000), pending updates, `dpkg --audit`
   problems, held packages (`held_ok=true`), a failing `sshd -t`, and, when `Prompt` already has the value the
   run needs, an offer other than `target_release`.
2. The upgrade (the guard asks): the same command without `--check`. It sets `Prompt` and checks the offer again
   (puts the prompt back and stops on a mismatch), snapshots, backs up the configuration (as for Debian, plus
   `/etc/update-manager` and `/etc/netplan`) and the installed package list to `/root/hm-dist-upgrade-<release>-
   <date>.{tar.gz,packages}`, then runs `do-release-upgrade -f DistUpgradeViewNonInteractive` in the transient
   unit `hm-dist-upgrade` (log `/var/log/hm-dist-upgrade.log` and `/var/log/dist-upgrade/`, `dist_upgrade_timeout`
   default 5400 s). Run this way it opens no second sshd on port 1022 and needs no `screen`; needrestart is
   suspended there too. It disables
   third-party sources (PPAs) itself and keeps local configuration. There is no reliable dry run, so the run
   compares the package list afterwards: a removed package matching `autoremove_protect` stops it before the
   reboot (install the replacement, or roll back). Then `dpkg --audit`, `sshd -t`, the reboot, the new release,
   the systemd units against before (`units`: enabled ones now disabled or masked, running ones stopped, renamed or gone, newly enabled; `-e restore_units=true` enables and starts the ones only disabled now, else the result gives the `systemctl enable --now` line; `hm_units_expected`, `units_ignore` left out; GitHub issue #266), `health_services` and no new failed units; `ports_missing` names the unit of a port
   that no longer listens.
3. Report `removed`, `sources_disabled` (re-enable each PPA once it has a build for the new release: uncomment
   the line or drop `Enabled: no`, then `apt-get update`), `review_config`, `autoremovable` and `zabbix_agent2`,
   as for Debian.
   Remove the snapshot after a good run (the user's yes).

## EL release upgrade (Rocky, Alma)

`playbooks/dist-upgrade-el.yml` upgrades Rocky Linux and AlmaLinux 8 to 9, one host per run; plan the order and
time with the user as for Debian. RHEL (subscription repositories) is refused: Red Hat's own leapp. An LXC
container gets `dnf --allowerasing distro-sync` (leapp needs its own kernel and bootloader); a VM gets
leapp/ELevate. Every option is listed in the playbook's header.
1. Pre-flight, read-only: `ansible-playbook ansible/playbooks/dist-upgrade-el.yml -e target=<host> -e target_release=9
   -e hm_scripts=$HM/scripts --check` (`hm_scripts` also gives it the EL9 module streams' support dates). It
   refuses other distributions, short space, pending updates, `dnf check` problems, version locks and a failing
   `sshd -t`. The space a container needs comes from the conflict test: the download plus what the packages grow
   by, plus 25 % (at least 500 MB). A VM needs 1.5 × its installed packages (at least 6000 MB) on the file system
   of `/var/lib/leapp`: leapp builds its target userspace there and then runs the transaction. Otherwise, and
   without the conflict test, the flat `dist_upgrade_min_free_mb` applies (default 3000); when set, it also replaces
   the computed figure. In a container it maps each enabled module stream to
   EL9: the same stream while EL9 supports it is enabled again after the reset; a retired one (`nodejs:20`) is
   refused with the oldest supported stream not older than it proposed and every supported EL9 stream listed with its end of support (the longest-supported one marked; what the application needs decides); a stream EL9 doesn't have falls back to
   EL9's default stream or package, refused when that is a downgrade (`nginx:1.24` → 1.20) or an upgrade while EL9
   offers streams (`nodejs:10` → 16). `el_module_streams=<name>:<stream>` picks a stream (the same one keeps it),
   `<name>:default` EL9's plain packages, listed with the streams when still supported (`nginx` 1.20, `php` 8.0,
   `postgresql` 13 until 2032: often the longest support, but maybe a downgrade: check the application),
   `el_allow_stream=<name>` accepts the fall back after checking what uses it (a database needs its data
   upgraded too). `network-scripts` (EL9 has none) goes without a yes only when NetworkManager runs the network
   and the legacy `network` service is off; otherwise the run refuses until NetworkManager takes over (from the
   node's console). It also reports the repositories (PowerTools becomes CRB, a hard-coded el/8 or rocky/8 URL
   or mirrorlist `?repo=…-8` is rewritten, EPEL's and RPM Fusion's release packages are swapped for EL9, one
   without an EL9 build needs `el_disable_repos`), known file conflicts (the python39 stack,
   iptables-ebtables), packages needing a compat library, pip tools in /usr/local/bin and SHA-1 or EL8 GPG keys,
   then dry-runs the transaction against the EL9 repositories in a temporary root (a copy of the rpm database
   with the module streams the run will have): the depsolve plus `rpm
   --test` on the downloaded set (`el_conflict_test=false` skips that), with each third-party package's signature
   checked against the keys its repository lists (a mismatch would stop distro-sync at "GPG check FAILED"; the
   finding names the package, its key and the listed ones). It lists downgrades (`downgrades`) and compares a
   vendor's EL9 release package with its EL8 repository file (`release_package_repositories`): an enabled section
   EL9 dropped (`zabbix-non-supported`) is refused with what was installed from it, until it is pointed to the
   new section (`zabbix-third-party`) or disabled (`el_disable_repos`). It refuses removals matching
   `autoremove_protect`, removals of packages installed from EPEL or a third-party repository (no EL9 build of
   them there, or the repository is disabled), and SHA-1 signed packages the transaction leaves as they are (EL9's
   rpm skips their headers, so rpm and dnf no longer see them), until the user accepts each one
   (`el_allow_remove`). An accepted SHA-1 signed package is removed before the upgrade, together with what needs
   it when the upgrade removes that anyway. On a Zabbix server or proxy it lists the SNMPv3 devices that host polls
   with DES privacy (`zabbix_snmpv3_des`, from `discovery/zabbix.json`: run `zabbix_api.py discover` first) and
   stops: EL9's net-snmp has no DES, so they would go unavailable the minute the upgrade is done. Move them to AES
   (device and `zabbix/config.yaml`), or authNoPriv while a device offers only DES, or accept after the user's yes
   with `-e el_snmp_des_ack=true` (GitHub issue #306). Show the user the report.
2. A container (the guard asks): the same command without `--check`. `stop_services` stops data services for a
   consistent snapshot; it snapshots, backs up repositories, GPG keys, SSH, PAM/NSS, SSSD, Kerberos and sudo to
   `/root/hm-dist-upgrade-el8-<date>.tar.gz` (+ `.packages`), prepares (module reset, the kept or chosen streams
   enabled again, conflicting packages
   removed, release packages swapped, repositories rewritten or disabled, a vendor's EL8 release package such as
   `zabbix-release …el8` dropped from the rpm database only, so distro-sync can't upgrade it and replace a
   repository file a role edits in place; the pre-flight lists them under `release_packages_dropped`) and runs
   distro-sync from `/root/hm-el-upgrade.sh`
   in the transient unit `hm-dist-upgrade` (log `/var/log/hm-dist-upgrade.log`; from the node: `pct exec <vmid>
   -- tail -f /var/log/hm-dist-upgrade.log`). The wait survives SSH failing while the libraries change. A failed
   transaction changes nothing; fix the cause and run again: it resumes after the swap. Then `rpm --rebuilddb` (EL9's
   rpm opens the EL8 database read-only, so it comes first), the compat packages, EL 9, `sshd -t` and the reboot.
   When a step after distro-sync fails, the host is on 9 but not restarted, and the message names the step; once
   it is fixed, the same command resumes there (state `synced`, from `/run/hm-dist-upgrade.synced`, which the
   restart clears). A failure before distro-sync starts the stopped services again; after it they
   stay stopped (start them once it is fixed or rolled back). distro-sync needs DNS, so the pre-flight refuses
   `stop_services` that include the container's own resolver (a loopback-only `resolv.conf`; `ipa` stops named).
3. A VM: the first run without `--check` installs ELevate (the newest `leapp-upgrade` build that reads the
   vendor's `leapp-data`: their repository-mapping formats must be equal; `-e leapp_upgrade_version=<evr>` pins
   one) and runs `leapp preupgrade`; report its inhibitors and
   high-risk entries and agree on fixes (`leapp_answers=<section.key=value>` answers its questions with `leapp
   answer --add`, so they count before the first preupgrade too). `errors` mean
   an actor failed and leapp's checks did not all run (leapp 0.21 marks them only in `leapp-report.txt`): the run
   fails, and `leapp_upgrade=true` refuses until a pre-upgrade run without errors. Then
   `-e leapp_upgrade=true` (the user's yes): `stop_services` stopped for the snapshot and backup only (started
   again before leapp builds its target userspace, which needs DNS; leapp's reboot stops them), `leapp upgrade`,
   the reboot into the upgrade
   (`leapp_reboot_timeout`, default 5400 s) and a check that EL 9 came up. When leapp's own space check stops the
   upgrade, the message says how to go on: free space or grow the disk, run the pre-upgrade check again, then
   upgrade with a new `-e snapshot_name=<name>` (the first run's snapshot stays).
4. After either run (or `-e el_after_only=true` on a host already on 9, without the space and pending-update
   checks): it lists the module streams and each stream package's version before and after (a major change:
   test what uses it), packages still built for EL8
   (`.el8`, `module+el8`, vendors' `.EL.8`), each with the packages that still need it (not removable alone: install
   the EL9 package providing the same first), packages rpm no longer lists (SHA-1 signed headers: `rpm -e
   --nosignature --nodigest <name>`, then the EL9 build), `removed_by_upgrade` (the backup's package list against
   now: EPEL-only packages the upgrade dropped, to reinstall or replace), every `*.rpmnew`/`*.rpmsave` file under
   /etc (`review_config`, after the sshd switch; older ones marked "before the upgrade", and "no package owns it" when
   the file's package is gone: safe to delete; "holds credentials" when the file's name or settings look like it
   holds passwords, keys or tokens). Never compare those with a plain `diff`, which prints the secrets: run
   `-e el_after_only=true -e el_config_diff=<file>,…` instead, which shows each file against its
   `.rpmnew`/`.rpmsave` with those values replaced by `<redacted>` (`config_diff`). Also listed: GPG keys to
   check, `repositories_changed` (a third-party repository whose URL changed in another way than 8 → 9 against
   the backup, e.g. a release package's file replaced a role's `[zabbix]`: run that role's playbook again),
   `zabbix_agent2` (a host the role set up: `zabbix-agent2.yml -l <host>`, so HostMetadata follows EL9),
   leapp's packages in `dnf.conf`'s `exclude=` (`dnf_exclude`), the SELinux mode against the one before
   (leapp leaves it permissive), pip tools and the inventory group to move the host to. Failed units are compared
   with the ones from before the upgrade; an `el_after_only` run reads those from the `.units` file next to the
   backup (none: "failed now (not compared)"). `el_cleanup=true` (the
   user's yes) sets SELinux back to enforcing when nothing was denied since boot (else it lists the denials grouped
   by process, source and target context to fix first; leapp's own denials from its last step on the first boot
   don't count), takes leapp's names out of `exclude=`, removes the known orphans
   (leapp's packages whatever their build), drops a vendor's EL8 release package nothing needs (`zabbix-release
   …el8`, `release_packages`) from the rpm database only, so its repository files (rewritten to `/9/`, or edited
   in place by a role) and keys stay; install the vendor's EL9 release package afterwards when there is one.
   It swaps mailx for s-nail and deletes SHA-1 and EL8 keys and keys that sign
   no installed package and have no key file (leapp's `vendors.d` imports; dnf imports one again when needed).
   It also settles the known `.rpmnew` files (`rpmnew_settled`; rpm leaves one only when the EL8 file had local
   edits, in a container usually the image's): `vimrc` (EL9's, keeping `set background=`), `sysconfig/sshd` when it
   sets nothing but what EL9's sshd ignores, in a container `pam.d/login`/`systemd-user` when their other lines
   are all in the EL9 file (EL9's, `pam_loginuid` commented out as before), and PostgreSQL's
   `pgdg-redhat-all.repo` (EL9's, with exactly the sections enabled before and their `exclude=`/`includepkgs=`;
   sections EL9 dropped are named; then `dnf makecache` imports the PGDG key from the package's local key file, so
   the next dnf call doesn't wait at the key prompt); the old file stays as `.rpmsave`,
   anything else stays in `review_config`. It marks the tools in use (`el_keep_packages`, default
   `hm_el_keep_packages` in `vars/patch-lists.yml`, and the MTA behind `/usr/sbin/sendmail`) as user-installed;
   `autoremovable` is then dnf's own list, removed with `patch-linux.yml -e autoremove=true` after a look. The EL8
   Python for Ansible (`python3.12`/`python3.11`, `old_python`) is removed once Ansible runs with EL9's `python3`
   and no package, pip install or script uses it; while the inventory still points at it, the result says to change
   `ansible_python_interpreter` and run `el_after_only=true el_cleanup=true` again. In a container, the units it
   fails on every boot are masked (`lxc_known_failures`: unprivileged kernel mounts and `rpc_pipefs`,
   `auth-rpcgss-module`, `chronyd` that can't set the clock).
   An `sshd_config` without the EL9 `Include` is reported; `el_sshd_config=rpmnew` switches to the EL9 file.
   The EL8 values of the login settings it would change (password logins, root login, Allow/Deny, X11 forwarding,
   the locale variables of `AcceptEnv`, …; port, `ListenAddress`, `AddressFamily`, key files, ciphers only when `sshd_config` set them) are kept in
   `/etc/ssh/sshd_config.d/01-hm-el8-kept.conf`. It refuses when `sshd -T` of the EL9 file with that drop-in would
   still change the port, addresses or key settings (a drop-in read first overrides it, or the EL8 value was only a
   default), or `sshd_config` has a `Match` block; after the switch `sshd -T` must show them before sshd reloads.
   `sshd_changed` compares `sshd -T` with the backup's (leapp puts the EL9 `Include` before the EL8 settings, so a
   drop-in such as `50-redhat.conf` can win: X11 forwarding back on): a setting `sshd_config` set itself is put back
   in `01-hm-el8-kept.conf` with `el_cleanup=true` (checked with `sshd -T`, else the old state stays and the
   result says why); EL9 defaults the EL8 file never set are only reported, and login settings are for the user to
   check. Any other keyword the EL8 file set that changed or is gone (`Subsystem`: EL9 defines `sftp` itself) is
   reported, not carried over. Then the stopped services started, the systemd units against before (`units`: enabled ones now disabled or masked, running ones stopped, renamed or gone, newly enabled; `-e restore_units=true` enables and starts the ones only disabled now, else the result gives the `systemctl enable --now` line; `hm_units_expected`, `units_ignore` left out; GitHub issue #266), `health_services`, no
   new failed units and the listening ports compared with before (each missing one with its unit and why) (a missing port is awaited up to
   `el_port_wait` seconds, default 120, as a service may still be starting). Move the host's inventory group yourself (with
   the user), and remove the snapshot after a good run (the user's yes).
   Databases: MariaDB's data gets `mariadb-upgrade` after the run (`el_db_upgrade=false` skips it; MySQL 8.0 does
   it itself). PostgreSQL's text indexes follow glibc's collation, which EL9 changes: the report lists databases
   built with the old version (PG 15+); `el_pg_reindex=true` (the user's yes: it locks each index while it
   rebuilds) runs `reindexdb --all` and refreshes their collation version. A PostgreSQL major change needs
   `postgresql-setup --upgrade` by hand. The same collation change comes with a Debian or Ubuntu release upgrade
   (a newer glibc): after it, check PostgreSQL for `collation version mismatch` and reindex.
Rollback: the snapshot (`pve_snapshot.py rollback` / `lxd_snapshot.py restore`, the user's yes). The backup
archive helps only to compare configuration files.

## Patch Proxmox nodes

One node per run; the next only after the previous one is back and its guests are restored. A node of another
site (`site_<name>` group): add `--site <name>` to both scripts; the playbook takes that site's plan by itself.
1. `proxmox_inventory.py --details`, then `pve_node_plan.py <node>` (read-only). It refuses while the
   cluster isn't quorate or another node is offline. Show the user the plan: per guest **migrate → node**
   (running, all disks on shared storage, no passthrough or local ISO; spread by relative free memory,
   never above `--max-mem-pct`, default 85), **ha** (HA node maintenance moves it), **stop** (pinned to
   the node: shut down cleanly, started again after), **stays-stopped**. `--no-migrate` stops instead
   of migrating. Migration needs compatible CPU types; HA guests on local disks need replication.
   A standalone node (no cluster) has nowhere to move guests: every running one is down during the reboot —
   say so and agree a time with the user. **A guest the control path runs through** (a router or firewall VM
   that routes this Mac's way to the node) must not be stopped first: the run would lose the node with every
   guest down and nothing to start them again. List it in the node's host var `pve_keep_running: [<vmid>]`
   (it needs onboot) and plan again: the plan shows **keep**, the guest runs until the reboot itself, Proxmox
   shuts it down with the node and onboot starts it. Not sure which guest it is? The reboot run checks
   (`ip route get` on the node toward this Mac) and refuses before anything stops when the next hop is a guest it
   would stop, naming it. Another way: run over an out-of-band address (`-e ansible_host=<public or BMC-side IP>`). In a cluster whose `proxmox.endpoint` is only this node, the scripts
   lose the API while it reboots: suggest adding another node's address (references/proxmox.md, API endpoints).
2. Approval for the node and the plan.
3. Upgrade only (guests keep running), reports `reboot_needed` and the plan as `planned_migrate` /
   `planned_ha` / `planned_stop` (`migrated`, `ha` and `stopped_and_restored` stay empty: nothing moved):
   `ansible-playbook ansible/playbooks/patch-proxmox-node.yml -e proxmox_patch_node=<host>`
   It also reports `new_failed_units`: systemd units that failed only after the upgrade (tasks/failed-units.yml,
   the same check as patch-linux.yml). Tell the user and look at `journalctl -u <unit>` before any reboot.
   `new_failed_disabled` lists new failed units that are disabled (the upgrade started a unit nobody uses, e.g. an
   unconfigured NUT server): they stay down after the reboot and don't block it.
4. Reboot run, a separate approval: add `-e reboot=if_required` (old name `allow_reboot=true`). It reboots only
   when a newer kernel is installed or `/var/run/reboot-required` exists. When step 3 reported `reboot_needed=False`
   but `restart_pending` lists services (corosync, lxcfs, ssh, …) still on replaced libraries, `-e reboot=always`
   reboots anyway, with the same checks and guest handling; ask the user first. Never create the flag file by hand
   instead. The playbook checks the plan against
   the live cluster (stale → refresh steps 1–2), records the guests in the node's plan (`state_before` in
   `discovery/pve-patch.json`), moves them off, reboots, waits for quorum, Proxmox services and Proxmox's own
   onboot start (`pve-guests`, with its startup delays; up to `pve_guests_timeout` seconds, default 1800), restores them,
   migrates them back (`-e migrate_back=false` leaves them where they are) and asserts every guest that ran runs again.
   First it waits for CI jobs on the guests that go down ("CI runners" above); `-e ci_jobs=ignore` after the user's yes.
   A guest that won't shut down cleanly, or a node that still runs guests ~2 minutes later, aborts the run before
   the reboot, with the stopped ones started again and HA maintenance off. Shutdown and that check have time
   limits, so a cut connection fails instead of hanging; if the node no longer answers then, the run says so
   instead of trying to start guests it can't reach. Recover by hand: log in over an out-of-band address (public
   IP, BMC, console), start the guests in startup order (the one that carries the path first) or reboot the node
   so onboot starts them, turn HA maintenance off if it was on, then add that guest to `pve_keep_running`.
   A new failed unit (not disabled) stops the reboot run before anything moves, while every guest still runs;
   once it is fixed, or the user accepts it, run again with `-e failed_units_accept=<unit>,<unit>`. After the
   reboot the units are compared again; one that fails then (`failed_after_reboot`) fails the run only at the end,
   after the guests are back.
5. Re-check the node: `ansible-playbook ansible/playbooks/check-updates.yml -e target=<host>` (the playbook doesn't update
   `discovery/updates.json`). Not `ssh_probe.py`: it is for onboarding and reads only OS facts (a managed host by
   its inventory name when those are needed).
6. Report: migrated, stopped/restored, still pending. Commit `discovery/pve-patch.json` and `discovery/updates.json`.

### ZFS pool upgrades

After a ZFS update a pool can have features that are supported but not enabled. `zpool status -x` still calls it
healthy, so `check-updates.yml` (`zfs_upgrade`) and the result of `patch-proxmox-node.yml` name them. Nothing is wrong
with such a pool: mention it once as optional, never as a security finding. Features `zpool upgrade` marks `(*)` are left
out, as it doesn't enable them.
`zpool upgrade <pool>` **can't be undone** and the skill never runs it by itself; the guard asks. Before the user decides:
- Wait until the node has run on the new kernel without trouble for a while: an older kernel or rescue system may not
  import the pool afterwards. `older_kernels` lists the installed ones with an older ZFS module; the version alone
  doesn't prove a feature is missing (`zpool upgrade -v` lists what the running one supports).
- A pool with `boot: true`: check `proxmox-boot-tool status` first. A node that boots through it reads the kernel from
  the ESP; legacy GRUB reads the pool itself and may not boot from it after the upgrade.
- One pool at a time, `zpool upgrade <pool>`, never `-a`; a pool that another host may have to import (disks
  moved to a spare node) only when that host's ZFS is as new.

### LVM-thin pools

A thin pool's metadata is checked (`thin_check`) only when the pool is activated: stopping every guest on it, or
the reboot, is its first check since the node booted. On Proxmox VE 9 (lvm2 2.03.31, thin-provisioning-tools
1.1) a pool that had run for months failed that check (`Check of pool <vg>/<pool> failed (status:64). Manual
repair required!`) and every guest on it was down until restored from backup (GitHub issue #91).
- `pve_node_plan.py` lists the node's local LVM-thin storages with the guests that stop on them and the node's
  uptime (the time since their last check).
- Before stopping anything, the reboot run refuses a pool whose `lv_attr` health character is set (F failed,
  M metadata read-only, D out of data) or whose metadata is 90 % used or more.
- `-e thin_check=true` also runs `thin_check -m` on a metadata snapshot of each active pool (reserved and released
  with `dmsetup message … reserve_metadata_snap` / `release_metadata_snap`; the guests keep running). Suggest it for
  a node with local LVM-thin guests and a long uptime. A failure stops the run with every guest still running:
  back the guests up (or move them) before anything else.
- After a failed activation: don't run `lvconvert --repair` first. Take a raw copy of the metadata LV
  (`<pool>_tmeta`, activated read-only, `dd` to another disk) so a later repair attempt can start from it, then
  `lvconvert --repair` (it failed with "no compatible roots found" in the reported case). Restoring the guests from
  backup into a recreated pool is the reliable way back; each step is a change on the node, with the user's yes.

## Windows

Search: check-updates.yml (read-only). Install: `playbooks/patch-windows.yml` (`ansible.windows.win_updates`),
always one host at a time, stopping at the first failure, so domain controllers and clustered roles never restart
together. Only the target's hosts in the `windows` group are patched; a run without `-e target` does nothing.
1. Show what would be installed: `ansible-playbook ansible/playbooks/patch-windows.yml -e target=<group|host> --check`
   (searches only: no download, install or snapshot). Report per host: the update titles, the count, and any
   `health_services not running now`.
2. Plan for the user: the categories (default `SecurityUpdates,CriticalUpdates`; `-e categories=…` takes any
   win_updates category, e.g. `UpdateRollups`), the reboot policy (default none: `reboot_pending` is reported;
   `-e reboot=true` lets win_updates reboot whenever an update needs it and install on until none is left), the
   order (domain controllers one after another, the one holding the FSMO roles last) and `health_services` (e.g.
   `-e health_services=NTDS,DNS` on a domain controller: each must run again within `health_timeout`, default 300 s).
   They are Windows service or display names, set in `group_vars/windows.yml` (template: `[]`; e.g.
   `["Zabbix Agent 2"]`), never inherited from `group_vars/all.yml`, whose Linux unit names (`zabbix-agent2`)
   don't exist on Windows. Before any host is patched, also in `--check`, every target must have them installed,
   else the run fails at once naming the missing ones; set the right names and run again.
   Offer the pre-patch snapshot as for Linux (`-e snapshot=true -e hm_scripts=$HM/scripts`): every target must map
   to a Proxmox guest that can be snapshotted, else the run refuses before patching; `-e snapshot_missing=skip`
   (the user's yes) patches physical hosts and other hypervisors' guests without one.
3. Run it with the user's yes (the guard asks). After each host: automatic services that ran before must still
   run, or the run stops there. Remove the `prepatch-YYYYMMDD` snapshots after a good run (`pve_snapshot.py delete`).
   The result splits the titles: `installed N (…)` by this run, `failed N (…)` with each HRESULT, and `found but
   not installed by this run`: updates it selected that were installed elsewhere meanwhile (Defender updates its
   own definitions) or superseded after a reboot. Report them as such, not as installed or failed; the refresh
   below shows whether any is still pending.
4. Refresh `check-updates.yml -e target=<same>` and report what is left (failed updates, `reboot_pending`).

**Which flag says a reboot is pending** (`tasks/win-reboot-pending.yml`, read-only, also in `--check`; both
playbooks): `cbs` (`HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`),
`wu` (`…\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`), `file_renames` (`PendingFileRenameOperations`
under `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager`; set by installers and some security software too)
and `server_manager_cache` (`RestartRequired` under
`HKLM:\SOFTWARE\Microsoft\ServerManager\ServicingStorage\ServerComponentCache`). updates.json keeps the ones set
in `reboot_pending_sources`; patch-windows.yml's result adds `win_updates` when the install itself needs a reboot.
Server Manager's cache value can outlive a clean reboot: when it is the only flag and the host booted after its
`LastModified_UTC`, the run says "likely stale Server Manager cache", records `reboot_pending: false` with
`reboot_pending_stale: [server_manager_cache]`, and OVERVIEW.md shows it as such: no reboot for it alone.
To look by hand (read-only, on the host):
`Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\ServerManager\ServicingStorage\ServerComponentCache' |
Select-Object RestartRequired, LastModified_UTC` and `(Get-CimInstance Win32_OperatingSystem).LastBootUpTime`.
An entry written before this has `reboot_pending` without sources: refresh it before acting on it.

## Appliances

Firmware updates for NAS/firewall/switch/BMC are vendor-specific and risky: report available
versions if the vendor API/CLI shows them, and give the user steps; don't automate unless
there's a tested role and explicit approval.

**TrueNAS** (references/windows-appliances.md "TrueNAS"): updates stay in the TrueNAS UI (System > Update for
TrueNAS itself, Apps for an app), each with the user's yes; a TrueNAS update reboots the NAS and restarts every app.
Before an app update (or a TrueNAS update), snapshot what it may change, with the user's yes:
1. `with_secrets.py truenas -- python3 $HM/scripts/truenas_api.py snapshot <nas> --app <app>` (read-only: the plan).
   It lists the app's ix-volumes dataset (`<pool>/ix-apps/app_mounts/<app>`, recursive) and the datasets its host-path
   volumes lie in; `--dataset <pool/path> [--recursive]` adds others, `--name <label>` sets the label in
   `hm-<label>-<UTC time>` (default `pre-update`). A problem (unknown app or dataset, a host path outside any dataset)
   stops it.
2. With the user's yes: the same command with `--apply` under `with_secrets.py truenas truenas-snapshot -- …`. It
   creates the snapshots with a second key (`secrets.truenas-snapshot`, env `TRUENAS_SNAPSHOT_API_KEY`) of a user
   that may only create snapshots: a local group with a privilege holding the `SNAPSHOT_WRITE` role (Credentials >
   Groups > Privileges), the user in that group, password login off; the read-only key never writes. It sends only
   `pool.snapshot.create` (`zfs.snapshot.create` on an older middleware) and stops at the first failure.
3. Update in the UI; check the app. Roll back (Datasets > Snapshots > Rollback) or delete the snapshots there: the
   script never deletes or rolls back. A rollback of `ix-apps` app data needs the app stopped first.
Snapshots don't cover an app's Docker volumes outside its datasets or anything on another pool; a TrueNAS update
keeps the previous boot environment (System > Boot) to boot back into.

MikroTik RouterOS has tested playbooks: `routeros-upgrade.yml` (RouterOS), then `routeros-routerboot-upgrade.yml`
(RouterBOOT), one device and one reboot at a time (references/windows-appliances.md "MikroTik RouterOS").

## When things go wrong

A host fails mid-patch → the play stops; nothing else is touched. Report what failed, the
host's state (package manager lock? broken dependency? service down?), and propose a fix.
Never retry a cluster member's reboot loop more than once without the user.
List failed, skipped and unreachable hosts in your report (check-updates writes them to
`discovery/updates.json` with `error`); the next run picks them up again. A playbook or hook of the skill that is itself
broken is a skill problem for `skill_issues.md` (SKILL.md §6).
