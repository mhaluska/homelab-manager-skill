# Changelog

## 0.90.1 — 2026-12-26

Patching a host with a CI runner no longer cuts off a job or fails because of one that has finished.

### Improved
- **A fix can get a second test result.** When a "works" result covered only a part and the issue still asks for a
  test, `issues.py tested` now also takes a result for the resolved entry. `issues.py fixed --github` lists such
  entries, and `--apply` leaves them resolved. ([#370](https://github.com/mhaluska/homelab-manager-skill/issues/370))

### Fixed
- **Updates no longer kill running CI jobs.** An upgrade of Docker, containerd or the runner restarts it, so
  `patch-linux.yml` now waits for running jobs before the update too, not only before a reboot. Without a reboot it
  starts the runner again itself. ([#367](https://github.com/mhaluska/homelab-manager-skill/issues/367))
- **GitLab runners finish their job before they are stopped.** A runner still pulling a job's image or sending its
  result looked idle and could be stopped too early. It is now asked to finish first, within the same time limit.
  ([#367](https://github.com/mhaluska/homelab-manager-skill/issues/367))
- **A finished CI job no longer fails the patch run.** Its containers were expected to run again after patching, so
  Docker was restarted for nothing and the host failed.
  ([#369](https://github.com/mhaluska/homelab-manager-skill/issues/369))

## 0.90.0 — 2026-12-26

Patch runs get quieter and safer: they wait for running CI jobs, restart alerts no longer page you, and you hear about
ZFS upgrades and wrong hardware clocks. A blocked network scan no longer marks running devices as missing.

### New
- **Reboots wait for running CI jobs.** Before a patch run reboots a host, or shuts down or restarts Proxmox guests,
  it waits until their GitLab, GitHub Actions, Forgejo or Gitea runners are idle and stops them until the boot. After
  30 minutes (`-e ci_jobs_timeout`) it stops with the jobs named, before anything goes down; `-e ci_jobs=ignore`
  reboots anyway. ([#367](https://github.com/mhaluska/homelab-manager-skill/issues/367))
- **You hear about ZFS pools with features left to enable.** `check-updates.yml` and `patch-proxmox-node.yml` name them
  as optional information, with whether the node boots from the pool and which installed kernels have an older ZFS.
  ([#368](https://github.com/mhaluska/homelab-manager-skill/issues/368))
- **Linux VMs can start with the right time.** `hm_time_rtc_utc: true` (role `hm_time`, off by default) switches a
  hardware clock read as local time to UTC, so a VM from an old install no longer boots with a wrong clock.
  `check-updates.yml` names the VMs it would help. Leave it off on a machine that also boots Windows.
  ([#366](https://github.com/mhaluska/homelab-manager-skill/issues/366))

### Improved
- **Restart notices after patching no longer page you.** With `-e zabbix=true`, a host that passes its health check
  keeps its maintenance window for another 15 minutes (`zabbix.maintenance_settle_minutes`, 0 = close at once). The run
  doesn't wait and lists lower-severity problems still open; a failed check still closes the window at once.
  ([#365](https://github.com/mhaluska/homelab-manager-skill/issues/365))

### Fixed
- **A blocked network segment no longer makes its devices look missing.** When macOS blocked the Mac's own segment
  during a `nmap_scan.py --site` sweep of several ranges, nothing said so and its devices were marked missing. Each
  range is now judged on its own, and the output names the blocked one. ([#364](https://github.com/mhaluska/homelab-manager-skill/issues/364))
- **Enabling ZFS pool features asks first.** `zpool upgrade <pool>`, `zpool upgrade -a` and `zpool set feature@…` can't
  be undone, but ran without a question. ([#368](https://github.com/mhaluska/homelab-manager-skill/issues/368))

## 0.89.0 — 2026-12-23

Zabbix host macros can be changed and removed again, and you now learn when a changed discovery filter really takes
effect.

### New
- **Know when a changed Zabbix discovery filter takes effect.** `zabbix_api.py plan` and `apply` now add a note when a
  macro they change is used to filter a discovery rule, with the longest time until it works. Many stock rules ignore
  an unchanged list for up to 6 hours, so excluding a file system can take far longer than the rule's interval.
  ([#363](https://github.com/mhaluska/homelab-manager-skill/issues/363))
- **Run a Zabbix check right away.** `zabbix_api.py execute-now <host> <key>` runs an item or discovery rule on a
  managed host after your yes, and shows the new value or which discovered items changed. It tells you beforehand
  when Zabbix may ignore the run. ([#363](https://github.com/mhaluska/homelab-manager-skill/issues/363))

### Fixed
- **Changing or removing a host macro works.** `zabbix_api.py apply` failed for every macro that already existed on a
  host, because its ID was never read from the server. ([#362](https://github.com/mhaluska/homelab-manager-skill/issues/362))
- **A bad ID stops `apply` before it changes anything.** All IDs in a plan are checked before the first write; until
  now, earlier changes in the plan could already be applied when a later one was refused.
  ([#362](https://github.com/mhaluska/homelab-manager-skill/issues/362))

## 0.88.4 — 2026-12-20

Two small report fixes: the security report no longer keeps stale copies of its NAS and DNS sections, and
`pve_guest.py reboot` prints the right uptime.

### Fixed
- **The security report stops copying its NAS and DNS sections below the marker.** `security_audit.py --report`
  treated its own TrueNAS, Synology NAS and Public DNS sections as written by hand and kept the old copy below the
  marker on every run, where it went stale. Copies earlier runs left there are removed when nothing in them was
  edited by hand. ([#361](https://github.com/mhaluska/homelab-manager-skill/issues/361))
- **`pve_guest.py reboot` reports the real uptime.** After waiting for the guest agent, the success line showed the
  uptime from the moment the guest came back (often "1 s"); it now reads it again before printing.
  ([#356](https://github.com/mhaluska/homelab-manager-skill/issues/356))

## 0.88.3 — 2026-12-20

Pending Proxmox changes can now be applied without root on the node, devices that don't answer keep their last
findings, and two checks stop failing on a stock Mac.

### New
- **Apply pending Proxmox changes with a reboot through the API.** `pve_guest.py pending` shows what the next
  Proxmox start changes and marks disks that only gain `aio=io_uring`; `pve_guest.py set-aio` adds that option to
  disks that lack it (a dry run unless `--apply`); `pve_guest.py reboot` reboots guests one at a time and waits until
  each is back with nothing pending, also when the guest is on the path to Proxmox. Root `qm set` on the node is no
  longer needed for the one-time step after 0.88.2. ([#356](https://github.com/mhaluska/homelab-manager-skill/issues/356))

### Fixed
- **`routeros_audit.py` runs again on the Mac's built-in Python.** One line used syntax only Python 3.12 and newer
  accept, so the script didn't start with macOS's `/usr/bin/python3` (3.9). The tests and CI now compile every
  script with that Python. ([#357](https://github.com/mhaluska/homelab-manager-skill/issues/357))
- **A NAS, router or firewall that doesn't answer keeps its last findings.** TrueNAS, Synology, RouterOS and
  OPNsense audits now keep the last good audit's findings next to `not-inspected`, and the security audit and
  OVERVIEW.md say "not reachable since <date>; findings as of <date>". Once the device answers again, the old
  "not read" error goes away, and an unreachable OPNsense no longer looks clean. ([#358](https://github.com/mhaluska/homelab-manager-skill/issues/358))
- **`check_env.py` no longer fails when your SSH key comes from `~/.ssh/config`.** An empty ssh-agent is now a
  warning when ssh's config gives your managed hosts an `IdentityFile` that exists; unattended runs need its
  passphrase in the keychain (`UseKeychain yes`). The row also tells "no agent reachable" apart from "agent has no
  keys". ([#359](https://github.com/mhaluska/homelab-manager-skill/issues/359))

## 0.88.2 — 2026-12-17

Growing a VM disk no longer stops the VM, Debian 12 templates build again from the ISO, and new VMs get your admin
login user in Ansible. A few setup traps are fixed too.

### New
- **Debian 12 ISO template.** `packer/debian-iso` ships `distros/debian12.pkrvars.hcl` with the last bookworm
  netinst ISO (12.15.0), which gets security support until mid-2028. ([#354](https://github.com/mhaluska/homelab-manager-skill/issues/354))

### Improved
- **`check_env.py` spots a Proxmox CA that Packer and OpenTofu don't trust.** On macOS they ignore
  `proxmox.ca_cert` and trust only the keychain, so a private CA could pass `proxmox:tls` and still fail builds
  ("failed to download ISO") or tofu runs with x509 errors. `check_env.py` now asks macOS too and, per host, prints
  the `security add-trusted-cert` command for you to run. ([#353](https://github.com/mhaluska/homelab-manager-skill/issues/353))
- **Help when an ISO build times out waiting for SSH.** The templates guide shows how to read the installer's
  screen, log and shell for the real error, such as a failed GRUB install. ([#354](https://github.com/mhaluska/homelab-manager-skill/issues/354))

### Fixed
- **OpenTofu no longer stops a running VM to grow its disk.** Because of a provider bug, a disk resize shut the VM
  down, resized and started it again. The VM module now sets `reboot_after_update = false`, so such an apply fails
  instead, and `references/proxmox.md` "Change size" shows how to grow a disk online and the one-time step after
  which `tofu apply` does it online too. ([#350](https://github.com/mhaluska/homelab-manager-skill/issues/350))
- **Hosts without their own login user log in as your admin user.** `group_vars/all.yml` now reads
  `defaults.admin_user` from homelab.yaml, so `ansible -m ping` to a new VM no longer uses your Mac's user name.
  A login user set for a group, a site or a host still wins. ([#355](https://github.com/mhaluska/homelab-manager-skill/issues/355))
- **Debian 12 builds from the ISO no longer stop at the boot loader.** The installer adds systemd-resolved after
  GRUB, so package downloads keep working, and no longer removes cloud-init along with the DHCP client. Debian 13
  builds are unchanged. ([#354](https://github.com/mhaluska/homelab-manager-skill/issues/354))
- **Proxmox in a one-site repo gets its OpenTofu environment.** With only your default site named, turning on
  Proxmox created no environment, so `tofu_init.py` had nowhere to run. `--add-components proxmox` now creates it;
  with several sites `init_repo.py --add-site <default site>` does, and `--sync-managed` lists it when it is
  missing. ([#351](https://github.com/mhaluska/homelab-manager-skill/issues/351))
- **An older plugin version no longer writes into a repo a newer one upgraded.** Every `init_repo.py` mode and
  `config_set.py` now refuse before writing anything, and the guard stops such a command and tells you to start a
  new session, which loads the newest version. ([#352](https://github.com/mhaluska/homelab-manager-skill/issues/352))
- **`verify_tls: false` now reaches Packer.** The Proxmox Packer plugin ignored the environment flag
  `with_secrets.py` set; the setting is now passed as the templates' `insecure_skip_tls_verify` variable.
- **A plain `rm` no longer asks for permission because of Claude Code's `rm` stand-in.** Claude Code can put its
  own stand-in for `rm` first on PATH; the guard took it for a script of yours that it couldn't check.

### Upgrading
- `init_repo.py --sync-managed` updates unchanged copies of the VM module, `group_vars/all.yml` and the Debian
  preseed. For edited copies it suggests the change, with your yes. Before the `all.yml` change, check which hosts
  switch to `defaults.admin_user` (appliances, BMCs) and set their own `ansible_user` where needed. The one-time
  `aio=io_uring` step for VMs whose disks OpenTofu will grow needs a power cycle: your call, in your maintenance
  window. ([#350](https://github.com/mhaluska/homelab-manager-skill/issues/350), [#355](https://github.com/mhaluska/homelab-manager-skill/issues/355))

## 0.88.1 — 2026-12-14

Firewall firmware updates now really take the Proxmox snapshot they announce, and ended Zabbix maintenance windows
can be cleaned up.

### New
- **Clean up finished maintenance windows.** `zabbix_api.py maintenance prune` lists the ended windows the skill
  opened (older than a day by default, `--older-than 0` for all of them); `--apply` deletes them. Other people's
  and running windows are never touched. ([#348](https://github.com/mhaluska/homelab-manager-skill/issues/348))

### Fixed
- **`firmware update --apply` and `package remove --apply` now take the Proxmox snapshot first.** On a firewall
  with `pve_vm` they snapshot the guest (on the firewall's own site) and print it; if that fails they stop before
  any change, and `--no-snapshot` skips it on purpose. Before, the snapshot appeared only in the plan and the
  update ran without a rollback point. ([#349](https://github.com/mhaluska/homelab-manager-skill/issues/349))

## 0.88.0 — 2026-12-11

Publish and remove sites on an OPNsense HAProxy, bring back Docker Compose projects that stayed down after a patch
reboot, and set package-manager options in `hm_packages`.

### New
- **See where HAProxy sends each public name.** `opnsense_api.py haproxy-sites <fw> [--host NAME]` lists each host
  rule with its backend, servers (with live state), frontend and the certificate served for it, with the
  read-only key. ([#345](https://github.com/mhaluska/homelab-manager-skill/issues/345))
- **Publish and remove a site on HAProxy.** `opnsense_api.py publish <fw> --host <fqdn> --to <address:port>` plans
  the server, backend, host rule and action; with `--apply` it saves config.xml, adds them, and reloads HAProxy
  only after a clean config test, undoing what it created if a step fails. `unpublish` removes a name's chain and
  refuses anything another site still uses. ACME certificates stay a manual step for now.
  ([#345](https://github.com/mhaluska/homelab-manager-skill/issues/345))
- **Package-manager settings and bootstrap packages in `hm_packages`.** `hm_packages_manager_options` sets single
  options in dnf.conf, zypp.conf, pacman.conf or an apt drop-in (for example `fastestmirror: "True"` for EL hosts
  stuck on a slow mirror). `hm_packages_bootstrap` installs packages such as `epel-release` before the
  repositories and the other package lists. Both are empty by default, so nothing changes until you set them.
  ([#344](https://github.com/mhaluska/homelab-manager-skill/issues/344), [#343](https://github.com/mhaluska/homelab-manager-skill/issues/343))

### Improved
- **Patching names the Compose project of a container that didn't come back.** When a Docker Compose container
  is still down after the reboot, `patch-linux.yml` names its project and directory and gives the command that
  starts it (`cd <dir> && docker compose up -d`). Opt in with `-e patch_compose_up=true` (or a host/group var) to
  have the run start those projects itself; the Result line names each one it started.
  ([#342](https://github.com/mhaluska/homelab-manager-skill/issues/342))
- **A failed patch run lists the hosts it never reached.** Patching still stops at the first failure. The end of
  the run now names the hosts of later batches, so you can patch them with `--limit` once the cause is fixed.
  ([#342](https://github.com/mhaluska/homelab-manager-skill/issues/342))

### Fixed
- **Check mode no longer fails on packages from a repository added in the same run.** The repository step of
  `hm_packages` forgot a repository change found earlier in the run, on every OS family.
  ([#344](https://github.com/mhaluska/homelab-manager-skill/issues/344))

## 0.87.1 — 2026-12-10

Fixes for the Zabbix agent upgrade path, the Zabbix report's old-agent count, the router audit's view of the
skill's own API users, and fixes waiting for a test.

### Fixed
- **Linux agents below your Zabbix version are named, with the step to upgrade them.** The Agent 2 role's Result
  line now shows the installed `zabbix-agent2` version. An agent below the configured line gets "run with
  `-e zabbix_agent_upgrade=true`", and `--check` with the flag says "would upgrade X → Y"; upgrades still happen only
  when you ask. ([#340](https://github.com/mhaluska/homelab-manager-skill/issues/340))
- **The Zabbix report counts old agents by host.** `zabbix_api.py report` counted one line per agent version, so 3
  hosts on 2 versions showed as "2 old agent(s)"; it now says "3 old agent(s) on 2 version(s)", and its hint names
  the upgrade step for both Linux and Windows. ([#339](https://github.com/mhaluska/homelab-manager-skill/issues/339))
- **The router audit no longer flags the skill's own API users.** `routeros_audit.py` reported the REST API users
  from `routeros-api-setup.yml` as "never logged in" (low) on every router until `routeros_api.py` first used them.
  Users in the API groups (`hm-api-read` / `hm-api-write`, or your `routeros_api_ro_group` / `routeros_api_rw_group`)
  are now only info, outside the security report; an existing accept entry for them can go.
  ([#341](https://github.com/mhaluska/homelab-manager-skill/issues/341))
- **Fixes resolved before the maintainer asked for a test now wait for one.** If `issues.py fixed --apply` resolved
  an entry before its issue got `status:needs-testing`, `fixed --github --apply` moves it back to `testing` with the
  release and what to exercise, so `issues.py tested` can post the result.
  ([#338](https://github.com/mhaluska/homelab-manager-skill/issues/338))

## 0.87.0 — 2026-12-10

Windows hosts need less hand work: an installed Zabbix agent gets its settings without pinning a version, and a
pending reboot says which flag set it. Fixes you reported that wait for a test now get the result posted back.

### New
- **Fixes waiting for a test are tried and reported back.** After a plugin update, `issues.py fixed --github --apply`
  keeps a fixed issue the maintainer wants tested (`status:needs-testing`) as `testing` instead of resolving it, with
  the playbook or script to exercise. When a later run exercises it, Claude drafts the result with `issues.py tested`
  (cleaned of site details like a report) and posts it on the issue only after your yes.
  ([#337](https://github.com/mhaluska/homelab-manager-skill/issues/337))
- **Find the Windows agent version and checksum to pin.** `zabbix_api.py agent-msi` reads the Zabbix download page
  and prints the newest Agent 2 MSI of your agent line with its SHA-256, ready to paste into `group_vars/windows.yml`
  after you confirm it on that page. It needs no token and changes nothing.
  ([#334](https://github.com/mhaluska/homelab-manager-skill/issues/334))

### Improved
- **Windows agents get their settings without an MSI pin.** `zabbix-agent2.yml -e target=windows` now configures an
  already installed Zabbix Agent 2 (drop-in, PSK, config test, restart) when `zabbix_agent_windows_version` and
  `zabbix_agent_windows_sha256` aren't set, and leaves its MSI alone. The pin is needed only to install or upgrade;
  an agent older than the server is named in the result with the step to upgrade it.
  ([#334](https://github.com/mhaluska/homelab-manager-skill/issues/334))
- **Windows hosts say which flag wants a reboot.** `check-updates.yml` and `patch-windows.yml` read Windows' reboot
  flags themselves (component servicing, Windows Update, pending file renames, Server Manager's cache), name them in
  the output and keep them in `discovery/updates.json` as `reboot_pending_sources`. OVERVIEW.md and the security
  audit count such a pending reboot. ([#335](https://github.com/mhaluska/homelab-manager-skill/issues/335))

### Fixed
- **No more pending reboot that a clean reboot doesn't clear.** When Server Manager's cached "restart required"
  value is the only flag and it is older than the last boot, the run reports a likely stale cache instead of a
  pending reboot. ([#335](https://github.com/mhaluska/homelab-manager-skill/issues/335))

## 0.86.0 — 2026-12-10

Windows hosts catch up with Linux: Zabbix agents get the PSK and follow the version you pin, and update checks and
patching say exactly which updates are pending, installed or done elsewhere. Security audits stop calling accepts
stale when their check didn't run.

### Improved
- **Windows update checks name every pending update.** `check-updates.yml` records each Windows host's pending
  updates with title, KB and categories in `discovery/updates.json`, plus updates left out only by their category
  (such as Defender definitions) as `other_categories`, and prints both. It also records the edition, build, last
  boot and pending reboot. ([#330](https://github.com/mhaluska/homelab-manager-skill/issues/330))
- **Windows Zabbix agents upgrade to the version you pin.** Raise `zabbix_agent_windows_version` and its SHA-256:
  `--check` shows "would upgrade X → Y", and the run upgrades one host at a time, sets the drop-in again on the
  installer's new config and checks that the agent answers. ([#333](https://github.com/mhaluska/homelab-manager-skill/issues/333))

### Fixed
- **Windows Zabbix agents get the PSK and the same settings as Linux.** `zabbix-agent2.yml` writes
  `zabbix_agent2.d\homelab-manager.conf` (Server, ServerActive, Hostname, ListenPort, and TLS with
  `zabbix.agent.psk_secret`), comments those keys out of the main config and tests it before a restart. The PSK file
  is readable by SYSTEM and Administrators only. Existing agents are configured again on the next run.
  ([#332](https://github.com/mhaluska/homelab-manager-skill/issues/332))
- **`patch-windows.yml --check` no longer waits minutes on Linux service names.** `group_vars/windows.yml` sets its
  own `health_services` (Windows names such as "Zabbix Agent 2"), and a health service that isn't installed fails
  the run at once, before any host is patched. ([#329](https://github.com/mhaluska/homelab-manager-skill/issues/329))
- **The Windows patch result says what this run installed.** It lists updates installed by this run, failed ones,
  and ones found but installed elsewhere (e.g. Defender's own update) or superseded. `ssh_probe.py` recognises
  Windows OpenSSH instead of guessing "network appliance". ([#331](https://github.com/mhaluska/homelab-manager-skill/issues/331))
- **Accepted findings are no longer called stale when their check didn't run.** An accept whose check was skipped
  (Zabbix's admin-token checks without that token, a Proxmox section the read-only token couldn't read) shows as
  "not checked this run" and is kept. Accepting both `pve-firewall-off` and `pve-firewall-accept-in`, or the Zabbix
  MFA keys together, no longer flags whichever state isn't current. ([#328](https://github.com/mhaluska/homelab-manager-skill/issues/328))
- **GitLab state caveat corrected.** `references/opentofu.md` says plan and apply need GitLab reachable from the
  machine running tofu; the state never goes through a remote site's VPN. ([#327](https://github.com/mhaluska/homelab-manager-skill/issues/327))

### Upgrading
- Repos with Windows hosts: add `health_services: []` (or Windows service names) to
  `ansible/inventory/managed/group_vars/windows.yml`. Then run `zabbix-agent2.yml -e target=windows -l <host>
  --check --diff` under `with_secrets.py`, and host by host; set a version and SHA-256 pin first. A PSK set by hand
  is replaced by `zabbix.agent.psk_identity`, so update the host's encryption in Zabbix right after.

## 0.85.0 — 2026-12-09

OpenTofu state can now live in your GitLab, with a local copy after every change, and importing existing guests
got safer: containers with passed-through devices or custom uid/gid mappings, and sites with their own defaults.

### New
- **OpenTofu state in GitLab.** Set `opentofu.state_backend: http` with `opentofu.gitlab.url` and `project`. Each
  environment gets its own GitLab-managed state with locking and version history. `tofu_init.py` sets it up from a
  `user:token` keychain item (kind `http_credentials`); `check_env.py` checks the token's scope and role. ([#326](https://github.com/mhaluska/homelab-manager-skill/issues/326))
- **A local copy of a remote state after every apply.** `tofu_state_copy.py` copies an S3 or GitLab state to the
  Mac without showing it and keeps the newest `opentofu.state_copies` (default 10); `check_env.py` warns when the
  copy falls behind. `references/opentofu.md` shows how to work from a copy while the remote is down. ([#326](https://github.com/mhaluska/homelab-manager-skill/issues/326))
- **Containers with passed-through devices can be managed and imported.** `containers` entries take
  `device_passthroughs` (dev0, dev1, … in order), such as `/dev/dri/renderD128` for transcoding, and
  `tofu_import_plan.py` copies them. Only root@pam may add or change one: use `pct set`, then copy it into the
  entry. ([#319](https://github.com/mhaluska/homelab-manager-skill/issues/319))
- **Custom uid/gid mappings stay in place.** `containers` entries take `idmaps`, so OpenTofu no longer removes a
  container's `lxc.idmap` lines. The token can't see them, so the import plan reminds you to copy them from
  `/etc/pve/lxc/<vmid>.conf`; a plan that removes an idmap or a device is never applied. ([#320](https://github.com/mhaluska/homelab-manager-skill/issues/320))
- **Exact steps from a raw PCI ID to a resource mapping.** `pve_pci_mapping.py plan <vm>` reads the VM and its
  node's PCI devices with the read-only token and prints the mapping, the `Mapping.Use` grant and the `qm set`
  steps with your passthrough options kept. You run them; then the VM can be imported. ([#318](https://github.com/mhaluska/homelab-manager-skill/issues/318))

### Improved
- **NUMA advice for large VMs.** The Proxmox snapshot records each node's CPU sockets. A new VM larger than one
  host socket gets `numa = true` and a matching sockets × cores split; small VMs stay at one socket. The drift
  report lists VMs that outgrow a socket without NUMA, as information. ([#324](https://github.com/mhaluska/homelab-manager-skill/issues/324))
- **The import step formats only what it wrote.** It runs `tofu fmt homelab.auto.tfvars imports.tf`, so a
  `variables.tf` whose defaults you edited stays as you left it. ([#316](https://github.com/mhaluska/homelab-manager-skill/issues/316))

### Fixed
- **Imports respect your own defaults.** When your `variables.tf` changed a default (say `tablet_device = false`
  or `disk_cache = "writeback"`), `tofu_import_plan.py` now writes the guest's real value where it differs, so the
  first plan no longer changes a guest marked "imported as is". ([#321](https://github.com/mhaluska/homelab-manager-skill/issues/321))
- **No link-local `ansible_host`.** The VM module skips 169.254.* addresses from the guest agent, and
  `tofu_to_inventory.py` warns about a host whose address is link-local or missing. ([#323](https://github.com/mhaluska/homelab-manager-skill/issues/323))
- **No false CPU drift on multi-socket VMs.** `drift_report.py` compares cores and sockets separately instead of
  cores per socket with total vCPUs. ([#322](https://github.com/mhaluska/homelab-manager-skill/issues/322))
- **`forget_host.py` cleans up more.** It also removes the guest from `discovery/containers.json`,
  `qnap-containers.json` and `compliance.json`, and lists other discovery files that still name it. ([#325](https://github.com/mhaluska/homelab-manager-skill/issues/325))
- **Fixes for reports sent as comments are credited.** `issues.py fixed --github` counts such a report as fixed when
  its issue is closed as completed and a maintainer comment links an installed release; `--apply` resolves it. ([#317](https://github.com/mhaluska/homelab-manager-skill/issues/317))
- **Switching state backends works.** The instructions and `tofu_init.py` now say `-- -migrate-state -force-copy`;
  without `-force-copy` OpenTofu stopped at its question. ([#326](https://github.com/mhaluska/homelab-manager-skill/issues/326))

### Upgrading
- `init_repo.py --sync-managed` updates unedited modules and environments itself. Where the `proxmox-lxc` module,
  an environment's `variables.tf`/`main.tf` or `proxmox-vm/outputs.tf` has local edits, upgrade notes offer the
  merge. Then check each unprivileged container OpenTofu manages for `lxc.idmap` lines and copy them into `idmaps`.
- With an S3 state, make the first copy: `with_secrets.py <state secret> -- python3 tofu_state_copy.py` per environment.

## 0.84.0 — 2026-12-09

Zabbix SNMP interfaces are now fully configurable and are written the way Zabbix 8.0 expects, your own templates can
be exported for editing, and an EL9 upgrade of a Zabbix server warns before it would cut off SNMPv3 devices on DES.

### New
- **Export your own Zabbix template to edit.** `zabbix_api.py template-export <name>` writes one template, with the
  triggers and graphs that span several items, to `zabbix/templates/<name>.yaml`, ready to change and import
  again. Cutting a template out of a full export by hand easily loses those parts. ([#310](https://github.com/mhaluska/homelab-manager-skill/issues/310))
- **Warning before an import deletes things.** `template-import --compare` lists the items, triggers, graphs and
  discovery rules an import would remove, first and as a warning, and the import itself stops until you add
  `--allow-removals`. ([#310](https://github.com/mhaluska/homelab-manager-skill/issues/310))
- **SNMPv3 DES and MD5 flagged.** The Zabbix audit now reports SNMPv3 devices using DES privacy (high) or MD5 auth
  (medium), and `dist-upgrade-el.yml` stops on a Zabbix server or proxy that still polls DES devices, since EL9
  can't talk DES at all. `-e el_snmp_des_ack=true` goes on after a review. Discovery keeps the protocols, never
  the community or passphrases. ([#306](https://github.com/mhaluska/homelab-manager-skill/issues/306))

### Improved
- **All SNMP settings in `zabbix/config.yaml`.** An interface's `snmp:` takes the version, community, bulk,
  max repetitions and the SNMPv3 settings (passphrases only as secrets). Keys you leave out keep the server's
  values, so an interface with bulk off no longer shows a change on every plan. ([#308](https://github.com/mhaluska/homelab-manager-skill/issues/308))
- **Hosts excluded from monitoring get no agent.** `zabbix-agent2.yml` skips hosts with `zabbix_monitor: false`
  or in a group listed in `zabbix.ignore_groups`, and lists them at the end. ([#305](https://github.com/mhaluska/homelab-manager-skill/issues/305))
- **Rudder handover of a mixed batch.** When hosts in one batch hand over different classes (EL with `locale`,
  Debian without), `cm_migrate.py rudder handover` prints the ownership, plan and apply steps once per group of
  hosts, so `config_plan.py --tags` no longer refuses. ([#311](https://github.com/mhaluska/homelab-manager-skill/issues/311))

### Fixed
- **Interface changes work on Zabbix 8.0.** Adding, changing or removing a host's interfaces now goes through one
  `host.update` with the whole list; Zabbix 8.0 no longer has the calls the apply used. ([#309](https://github.com/mhaluska/homelab-manager-skill/issues/309))
- **Deleting the last host of a maintenance window.** A host that is the only member of a maintenance the skill
  opened gets that maintenance closed in the same plan before the delete; any other such maintenance is named in
  the plan instead of failing at apply. ([#312](https://github.com/mhaluska/homelab-manager-skill/issues/312))
- **Saving a Zabbix plan outside the repo.** `zabbix_api.py plan --out` with a path outside the repo saves the
  plan instead of crashing. ([#307](https://github.com/mhaluska/homelab-manager-skill/issues/307))
- **`config_set.py` keeps YAML tidy.** Appending mappings to an empty list writes block style, not one long line
  ([#314](https://github.com/mhaluska/homelab-manager-skill/issues/314)), and a comment goes back to its column when a long value gets shorter. ([#315](https://github.com/mhaluska/homelab-manager-skill/issues/315))

### Upgrading
- Run `zabbix_api.py discover` once so `discovery/zabbix.json` records the SNMP protocols, then `audit`; the
  upgrade advisor suggests it.

## 0.83.0 — 2026-12-09

Your public DNS zones at Cloudflare and Active24 can now live in the repo as data: see what is in them, what
changed at the provider, change them through a plan you approve, and check them against HAProxy and your
certificates.

### New
- **Public DNS zones as data.** `dns_api.py export <zone>` writes a zone's records into `dns/<zone>.yaml`; `plan`
  then shows what differs from the provider per record set (adds, changes, removals, destructive ones marked) and
  `drift` feeds `drift_report.py`, so a record changed in the provider's web UI shows up. Cloudflare needs a
  read-only API token, Active24 its REST API v2 key; `zones --provider …` lists the zones a key sees.
  ([#313](https://github.com/mhaluska/homelab-manager-skill/issues/313))
- **Change DNS records through a plan.** `dns_api.py apply <zone> --plan-id <id> --apply` writes exactly the plan
  you said yes to, refuses when the zone changed since, and needs `--allow-destructive` for removals. It keeps a
  snapshot of the zone in `dns/export/<zone>.yaml` to go back to and reads the zone back afterwards. Cloudflare
  needs a second token with DNS Edit. ([#313](https://github.com/mhaluska/homelab-manager-skill/issues/313))
- **Cross-check public DNS against HAProxy and certificates.** `dns_api.py check` finds HAProxy rules and ACME
  certificate names without a DNS record, CNAMEs pointing at names that don't exist (subdomain takeover risk) and
  internal addresses in a public zone; `security_audit.py` lists them. It uses what `opnsense_api.py audit` now
  records. ([#313](https://github.com/mhaluska/homelab-manager-skill/issues/313))
- **Clean up DNS when a guest goes away.** `forget_host.py` now also lists a removed guest's public DNS records,
  including the names HAProxy sent only to it and CNAMEs pointing at them, plus the HAProxy rules and certificate
  names left on the firewalls. `dns_api.py forget <host> --write` takes the records out of the data, ready to plan
  and apply. ([#313](https://github.com/mhaluska/homelab-manager-skill/issues/313))
- **Spot domains served by another provider.** `dns_api.py info` and `zones` check each zone's delegation and say
  when the records at a provider are not what the internet sees, because the domain points to another one.
  ([#313](https://github.com/mhaluska/homelab-manager-skill/issues/313))

### Upgrading
- Add the `dns` part with `init_repo.py --add-components dns` if you want it, then follow `references/dns.md`
  to create the keys and list your zones.

## 0.82.0 — 2026-12-09

The Rudder handover now runs to the end with the skill's own commands, and changing Zabbix host metadata is safe
across sites. Also: many fixes found during a real 55-host migration, and better OpenTofu imports.

### New
- **Take hosts out of Rudder and decommission them.** `cm_migrate.py rudder exclude --host …` takes a batch out of
  every Rudder rule through one static exclusion group (`--undo` puts them back); `rudder decommission` removes the
  agent and its leftovers, then deletes the node. Both are dry runs until `--apply`, need a new `rudder-rw` token,
  and `rudder handover` now prints them. ([#300](https://github.com/mhaluska/homelab-manager-skill/issues/300))
- **Preview what autoregistration would add.** `zabbix_api.py discover` records the groups and templates each
  action adds, and `zabbix-agent2.yml` stops a host whose new HostMetadata would add any you don't have
  (`--check -e zabbix_agent_host_metadata_force=true` shows them all). With several sites, `discover` warns about
  a site without its own metadata tag. ([#304](https://github.com/mhaluska/homelab-manager-skill/issues/304))
- **`{os_tag}` in HostMetadata patterns.** `RHEL-9` for RHEL, Rocky, AlmaLinux, CentOS and Oracle Linux,
  `Debian-13` or `Ubuntu-24` elsewhere. New repos use it by default; existing patterns render as before. ([#302](https://github.com/mhaluska/homelab-manager-skill/issues/302))
- **An explicit `ansible_host` for guests.** VM and container entries take an optional `ansible_host`, for a
  multi-NIC VM (a router) whose guest agent lists another address first. `tofu_import_plan.py` fills it from your
  inventory, and `tofu_to_inventory.py` warns when a generated address replaces the one in `hosts.yml`. ([#289](https://github.com/mhaluska/homelab-manager-skill/issues/289))
- **Opt in to the sshd_config.d include.** `hm_hardening_sshd_include: true` adds the `Include` of
  `sshd_config.d` (OpenSSH 8.2 and later, checked with `sshd -t`) after listing the drop-ins on the host that will start to apply. ([#298](https://github.com/mhaluska/homelab-manager-skill/issues/298))

### Improved
- **HostMetadata follows a release upgrade.** A value the role rendered from your current pattern follows new
  facts without force, through the preview; any other value is kept and reported with what it would be. The
  release-upgrade playbooks name `zabbix-agent2.yml` for hosts with the agent. ([#303](https://github.com/mhaluska/homelab-manager-skill/issues/303))
- **Real per-class Rudder compliance in parity.** `rudder read` asks Rudder for compliance per directive, so
  `rudder parity` shows a value per class instead of `Rudder ?`; an older read falls back to the node's value
  and says to read again. ([#297](https://github.com/mhaluska/homelab-manager-skill/issues/297))
- **Imports fit your inventory.** `tofu_import_plan.py` puts Windows VMs into the `windows` group, so Linux runs
  skip them, and suggests tags from discovery (OS, container runtime) as a comment. ([#288](https://github.com/mhaluska/homelab-manager-skill/issues/288)) ([#287](https://github.com/mhaluska/homelab-manager-skill/issues/287))
- **The plan shows where sshd lines really go.** Where `sshd_config` doesn't read `sshd_config.d` (a file an old
  tool replaced), `hm_hardening`'s check now shows the lines going to the top of `sshd_config`, as the apply
  does, and says why; `cm_migrate` lists such hosts in `unmapped.md`. ([#298](https://github.com/mhaluska/homelab-manager-skill/issues/298))
- **`ack`, `maintenance` and `gate` take hosts that only `zabbix/config.yaml` lists.** They resolve them as `plan`
  does, by short or full name, and say why when they refuse one. ([#294](https://github.com/mhaluska/homelab-manager-skill/issues/294))
- **A 403 from `proxmox_inventory.py get` names the real cause.** Endpoints that need more than read-only, such as
  `/storage/<id>`, say so with read-only alternatives; the snapshot keeps each storage's `pool`, `path` and
  `mountpoint`. ([#290](https://github.com/mhaluska/homelab-manager-skill/issues/290))

### Fixed
- **`zabbix_api.py plan` without `--admin` no longer crashes.** With `manage_access` on, it notes the users and
  roles it skipped. ([#293](https://github.com/mhaluska/homelab-manager-skill/issues/293))
- **`hm_users` entries without `groups` work.** The keys-only `root` entry from `rudder map` no longer fails. ([#295](https://github.com/mhaluska/homelab-manager-skill/issues/295))
- **`hm_locale` leaves EL hosts with `glibc-all-langpacks` alone.** It no longer installs language packs there. ([#299](https://github.com/mhaluska/homelab-manager-skill/issues/299))
- **Template paths in the docs.** `hm_files` templates belong in `ansible/playbooks/templates/` and files in
  `ansible/playbooks/files/`; new repos get the folder. ([#296](https://github.com/mhaluska/homelab-manager-skill/issues/296))
- **The commit hook accepts `os.environ["X"]`.** It is a reference, not a literal secret. ([#301](https://github.com/mhaluska/homelab-manager-skill/issues/301))

### Upgrading
- `upgrade_notes.py` offers, each with your yes: the `ansible_host` attribute in your environments' tofu files,
  the `rudder-rw` token and decommission playbook for a Rudder migration, a `discover` run that records the
  autoregistration actions, and switching your HostMetadata pattern to `{os_tag}`.
- The next `zabbix-agent2.yml` run adds a pattern comment to each agent's drop-in, which restarts the agent once.

## 0.81.0 — 2026-12-08

Moving off Rudder needs far less hand work: the migration understands the techniques a real Rudder setup uses,
puts shared defaults into inventory groups once, and turns old whole-file copies into small override files.

### New
- **Old whole-file copies become override files.** Rudder setups often replace a whole config file (`/etc/vimrc`,
  `/etc/vim/vimrc`) that today's distributions extend with an override file. `cm_migrate.py rudder dropins` reads
  the stock file on one host per OS and drafts `vimrc.local` with only what your copy adds; the handover puts the
  distribution's file back. A file with no override, such as `/etc/sysconfig/sshd`, simply goes back to stock,
  which also undoes an old `CRYPTO_POLICY=` that took sshd out of the system crypto policy on EL8. ([#292](https://github.com/mhaluska/homelab-manager-skill/issues/292))
- **Lists in parts.** `hm_packages_present__base` in one group and `hm_packages_present__backup` in another now
  both apply to a host in both groups: `config.yml` adds every `hm_<var>__<part>` list to its list.
  ([#292](https://github.com/mhaluska/homelab-manager-skill/issues/292))
- **More sshd settings without taking over sshd_config.** `hm_hardening_sshd_settings` puts keywords such as
  `MaxAuthTries` or `LoginGraceTime` into the skill's sshd drop-in, after the audit fixes, checked with `sshd -T`.
  ([#292](https://github.com/mhaluska/homelab-manager-skill/issues/292))

### Improved
- **`cm_migrate.py rudder map` maps what Rudder setups actually use.** SSH server settings, services, the time
  zone, CA certificates, the locale, plain files and the MOTD (as a template with Ansible facts) become data
  instead of "map by hand". Rudder's own agent and repository are left out, and so are sshd values Rudder only
  wrote as defaults (EL keeps logging logins to `/var/log/secure`); the drafts say what to check.
  ([#292](https://github.com/mhaluska/homelab-manager-skill/issues/292))
- **Shared defaults land in groups, not in every host file.** A value the hosts of an inventory group share goes
  to that group once, e.g. the base packages of each OS; hosts that only a Rudder rule groups get a proposed new
  group. ([#292](https://github.com/mhaluska/homelab-manager-skill/issues/292))

## 0.80.0 — 2026-12-08

Fixes for Rocky Linux and AlmaLinux 8 → 9 upgrades: a run that stopped after distro-sync picks up where it left off,
the dry run checks package signatures and vanished repositories, and the report after the upgrade is more accurate.

### New
- **Compare configuration files without printing secrets.** `review_config` marks `.rpmnew`/`.rpmsave` files that
  hold credentials, and `-e el_config_diff=<file>,…` shows each one against its pair with passwords, keys and
  tokens replaced by `<redacted>`. Use it instead of a plain `diff`.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7522376000))

### Improved
- **The dry run checks signatures and the vendor's EL9 repositories.** A third-party package that its
  repository's keys don't verify stops the pre-flight instead of distro-sync, and so does an enabled repository
  that the vendor's EL9 release package no longer has (Zabbix's `zabbix-non-supported`). Downgrades are listed too.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7497560316))
- **PostgreSQL's pgdg repository file is settled.** `el_cleanup=true` takes the EL9 file, enables the same
  sections as before with their `exclude=` lines, and imports the PGDG key from its local file, so the next dnf
  call doesn't wait at the key prompt.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7498298043))
- **leapp VMs need the space leapp really uses.** The pre-flight asks for 1.5 × the installed packages (at least
  6000 MB) where `/var/lib/leapp` lives. If leapp's own space check still stops the upgrade, the message says how to
  go on.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7516468473))
- **Two more known container failures.** `chronyd` (a container can't set the clock) and `rpc_pipefs` (in an
  unprivileged container) are reported and masked on request like the kernel mounts.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7517304419))

### Fixed
- **A container upgrade that failed after distro-sync resumes.** The rpm database is now converted before the
  compat libraries are installed, which made that install fail. If a step after distro-sync still fails, the
  message names it, and the next run continues from there to the restart.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7497559909))
- **`leapp_answers` work before the first pre-upgrade check.** They are stored with `leapp answer --add`, so a
  fresh VM no longer needs a second run.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7495256785))
- **leapp's own SELinux denials no longer keep a VM permissive.** Those from leapp's last step on the first boot are
  left out, and the others are listed by process and context.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7516579953))
- **`el_after_only` no longer reports old failures as new.** Failed units are compared with the list saved next to
  the backup, or reported as "not compared" when there is none.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7517304419))

## 0.79.1 — 2026-12-08

A fix for SSH hardening on openSUSE Leap 16.

### Fixed
- **`hm_hardening` keeps PAM on for sshd on openSUSE Leap 16.** 0.79.0 took the missing `/etc/pam.d/sshd` for an
  sshd without PAM and wrote `sshd_config` without `UsePAM`, so sshd ran without PAM sessions and limits; the role
  now finds the vendor file in `/usr/lib/pam.d` and only skips devsec's MOTD edit there.
  ([#291](https://github.com/mhaluska/homelab-manager-skill/issues/291))

### Upgrading
- A Leap 16 host hardened with 0.79.0 gets `UsePAM yes` back on the next `config.yml` run with the hardening class.

## 0.79.0 — 2026-12-08

The configuration roles now work on Alpine, openSUSE Leap 16 and Arch Linux as well, and are tested there on every
change.

### Improved
- **The roles are tested on Alpine, openSUSE Leap 16 and Arch Linux.** Each role runs on them in CI next to Debian,
  Ubuntu and Rocky Linux: applied, applied again without changes, then checked. Bugs in other projects the roles
  work around are tracked in [#291](https://github.com/mhaluska/homelab-manager-skill/issues/291).

### Fixed
- **`hm_storage` no longer trusts busybox's `blkid` on Alpine.** It reads no signatures, so a disk with data looked
  empty; the role now installs util-linux's `blkid` and `lsblk` and refuses to touch a device when only busybox's
  is there.
- **Alpine hosts run the roles through.** `hm_hardening` handles an sshd built without PAM, sshd is reloaded only
  when it runs, `hm_services` refuses `cron_file` (busybox crond reads no `/etc/cron.d`), `hm_backup` creates its
  script's directory, `hm_logging` creates `/etc/rsyslog.d`, and `hm_packages` in check mode lists the packages it
  would remove instead of failing.
- **openSUSE Leap 16 hosts run the roles through.** sshd's vendor configuration in `/usr/etc/ssh` is read by
  `hm_hardening`, `hm_users`, `ssh-keys-only.yml` and `sshd-settings.yml`, and `hm_firewall` loads its rules at boot
  with its own `hm-firewall.service` where nftables has no service or no main configuration (Leap 15 and 16).
- **Arch hosts forward their logs.** `hm_logging` sends from syslog-ng's `s_local` source, the one Arch's
  configuration defines.

## 0.78.1 — 2026-12-07

Fixes for Rocky Linux and AlmaLinux 8 → 9 upgrades: a role's repository survives, a leapp VM upgrade isn't refused
by its own leapp build, and stopped services come back when a run fails.

### Fixed
- **A vendor's release package no longer overwrites a role's repository.** EL8 release packages of third-party
  repositories (such as `zabbix-release`) are dropped from the RPM database before distro-sync, so their EL9 build
  can't replace a repository file a role manages; the pre-flight lists them. The result's `repositories_changed`
  names any third-party repository whose address changed beyond 8 → 9.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7489585528))
- **leapp VM upgrades accept the leapp build the run chose.** A newer leapp build in the ELevate repository no longer
  counts as a pending update, the pre-flight shows the installed leapp version instead of "not installed", and the
  installed build is used even when the repository hides it.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7492504249))
- **`stop_services` come back when a run fails.** A VM starts them again right after the snapshot, before leapp
  needs DNS; a failure before distro-sync or leapp starts them again; and a container's pre-flight refuses to stop
  its own DNS server (such as an IdM server's named, stopped with `ipa`).
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7492504821))

## 0.78.0 — 2026-12-07

Playbooks now run from the repository root, containers stop reporting the same failed units after every boot, and
Rocky Linux and AlmaLinux 8 → 9 upgrades leave less behind.

### New
- **Run playbooks from the repository root.** A generated `ansible.cfg` at the root follows `ansible/ansible.cfg`,
  so `ansible-playbook ansible/playbooks/<x>.yml` finds the inventory from where Claude Code runs; the docs now use
  that form, and a run without targets says where to start from. ([#284](https://github.com/mhaluska/homelab-manager-skill/issues/284))
- **Known container failures are named and can be masked.** Units that fail on every boot of an LXC container
  (kernel mounts in unprivileged ones, `auth-rpcgss-module` with nfs-utils) are listed after `patch-linux.yml`;
  `-e lxc_mask_known=true` masks them, and `lxc-baseline.yml` and `el_cleanup=true` mask them on their own.
  ([#285](https://github.com/mhaluska/homelab-manager-skill/issues/285))
- **EL9's plain package is offered next to newer module streams.** When a stream retires and EL9's default package
  (no module) is supported longer, the pre-flight lists `el_module_streams=<name>:default` with its end of support,
  and the security audit names it too, as a downgrade to check. ([#286](https://github.com/mhaluska/homelab-manager-skill/issues/286))

### Improved
- **Autoremove keeps development packages and the ones you name.** `-devel`, `-headers` and `-doc` packages are no
  longer taken, and `-e autoremove_allow=pkg1,pkg2` lets autoremove take protected packages you have checked; the
  skip message lists them ready to paste. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7466542351))
- **`AcceptEnv`, `SetEnv` and other kept SSH settings survive the EL9 switch.** The `sshd_config` comparison carries
  them over, and lists any other setting it does not carry so you can check it.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7484888887))
- **Third-party release packages are cleaned up after the upgrade.** EL8 release packages of repositories such as
  Zabbix are listed under `release_packages`, and `el_cleanup=true` drops them from the RPM database while their
  repository files stay. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7480658527))

### Fixed
- **Repositories with `rocky/8` or `almalinux/8` in their URL move to EL9.** They counted as plain and kept pointing
  at EL8 packages. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7480658527))
- **`libcgroup` is cleaned up with the other EL8 leftovers.** ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7476859031))

### Upgrading
- `init_repo.py --sync-managed` adds the root `ansible.cfg` and the updated playbooks; an `ansible.cfg` you wrote
  yourself at the root is left alone.
## 0.77.11 — 2026-12-06

A fix for updating existing repositories to 0.77.10.

### Fixed
- **Updating a repository adds every new file the updated playbooks need.** `init_repo.py --sync-managed` added
  `tasks/units-state.yml` with 0.77.10's upgrade playbooks but not `tasks/units-state.sh`, which it runs, so the
  next release upgrade would stop there. The sync now follows new files to the files they use.

## 0.77.10 — 2026-12-06

Release upgrades now notice services they left disabled or stopped, not only failed ones.

### Fixed
- **Services the upgrade disabled or stopped are reported, and can be started again.** A unit that came back
  disabled (coturn after an EL upgrade) is not "failed", and timers or agents have no port, so neither check saw it.
  `dist-upgrade-el.yml`, `dist-upgrade-debian.yml` and `dist-upgrade-ubuntu.yml` now record the systemd units before
  the upgrade and list under `units` what is disabled, stopped, renamed or gone after it; `-e restore_units=true`
  enables and starts the ones only disabled now. `ports_missing` names the unit behind a port that no longer
  listens. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7466341611))

## 0.77.9 — 2026-12-06

Cleaner endings for Rocky Linux and AlmaLinux 8 → 9 upgrades, and a playbook run with `-l` but no target now fails
instead of doing nothing.

### Improved
- **`el_cleanup=true` finishes the clean-up you did by hand.** It marks tools in use (`at`, `bc`, `less`, `man-db`,
  `python3-pip`, the mail server, … — `el_keep_packages`) so autoremove keeps them, and `autoremovable` shows dnf's
  own list for `patch-linux.yml -e autoremove=true`. The EL8 Python for Ansible goes once Ansible runs with EL9's
  `python3`, and kernel mounts an unprivileged container can't do are masked. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7465577147))
- **Known `.rpmnew` files are settled.** `vimrc`, `sysconfig/sshd` and, in containers, `pam.d/login` and
  `systemd-user` take the EL9 file when the old one only had the image's edits (`pam_loginuid` stays off); the old
  file is kept as `.rpmsave`. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7465577147))
- **`review_config` lists every `.rpmnew` and `.rpmsave`.** It is collected after the `sshd_config` switch, so a file
  the switch used is gone from it; files from before the upgrade are marked, and so are those no package owns any
  more. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7465576942))
- **A retired module stream shows all choices with their end of support.** For `nodejs:20` the pre-flight lists
  `nodejs:22 → 2027-04-30 (oldest compatible)` up to `nodejs:26 → 2029-04-30 (longest support)`, so one choice
  avoids a second switch after the upgrade. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7465577408))

### Fixed
- **`-l` without `-e target` fails instead of doing nothing.** The target check was skipped whenever `-l` was given,
  so `patch-linux.yml -l host` patched nothing and exited 0. It now says the playbook needs `-e target`, and fails
  too when `-l` leaves none of the target's hosts. ([#283](https://github.com/mhaluska/homelab-manager-skill/issues/283))

## 0.77.8 — 2026-12-06

Rocky Linux and AlmaLinux 8 → 9 upgrades of VMs with leapp: leapp's own errors stop the run, the leapp build that
fits the vendor's data is installed, and what leapp leaves behind is reported and, with `el_cleanup=true`, tidied up.

### Improved
- **What leapp leaves behind is reported and cleaned up.** After the upgrade the result lists packages the upgrade
  removed (`removed_by_upgrade`), vendor builds still marked `.EL.8`, leapp's packages in `dnf.conf`'s `exclude=`
  (`dnf_exclude`), GPG keys that sign nothing installed, and SELinux left permissive. `el_cleanup=true` removes
  leapp's packages and those keys, clears the exclude, and sets SELinux back to enforcing when nothing was denied.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7464632061))
- **SSH settings changed by the upgrade are found and put back.** leapp puts the EL9 `Include` before your
  `sshd_config`, so a drop-in such as `50-redhat.conf` can turn X11 forwarding back on. `sshd_changed` compares
  `sshd -T` with the backup; `el_cleanup=true` restores the values your `sshd_config` set, checked before sshd
  reloads. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7464632061))

### Fixed
- **leapp errors stop the pre-upgrade and the upgrade.** leapp marks some blockers only as "error" entries in its
  report, so the pre-upgrade looked clean and the upgrade then failed half-way. Those entries are now listed and
  stop the run before the snapshot, with what to fix next. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7464631830))
- **The leapp build matches the vendor's data.** A newer `leapp-upgrade` than the vendor's `leapp-data` expects
  stopped with a repomap version error. The run now picks the newest build that reads the installed data and says
  which; `-e leapp_upgrade_version=<epoch:version-release>` picks one yourself. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7464631556))

## 0.77.7 — 2026-12-06

Fixes for Rocky Linux and AlmaLinux 8 → 9 upgrades and for the autoremove count on EL hosts: the PostgreSQL collation
refresh really refreshes, the switch to the EL9 `sshd_config` keeps `AddressFamily`, and `check-updates.yml` counts
only what `dnf autoremove` would remove.

### Improved
- **The EL9 `sshd_config` switch keeps your address family, listen addresses and port.** With `el_sshd_config=rpmnew`
  an `AddressFamily inet` (or a `ListenAddress` or `Port` set in `sshd_config`) refused the switch on every host. Those
  EL8 values now go to `01-hm-el8-kept.conf` too, and the switch is refused only when SSH would still log in
  differently with them in place. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7463268112))

### Fixed
- **The PostgreSQL collation refresh is really done.** `-e el_pg_reindex=true` reported "collation version refreshed"
  while psql had rejected the statements, so `datcollversion` stayed at 2.28. Now each statement runs, errors are
  reported, and the result says "refreshed" only when no database is left with the old version.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7462463995))
- **`autoremovable` counts what `dnf autoremove` really removes.** On EL hosts the count included packages dnf
  protects (EL9's `grub2-tools-minimal` and what it needs). `check-updates.yml` and `patch-linux.yml` now use dnf's
  own answer; the kept ones are listed under `autoremove_kept`. ([#282](https://github.com/mhaluska/homelab-manager-skill/issues/282))

## 0.77.6 — 2026-12-06

Database servers get looked after in a Rocky Linux or AlmaLinux 8 → 9 upgrade, and playbooks no longer report
success when they ran on no host at all.

### New
- **MariaDB data is upgraded with the server.** When the EL upgrade moves MariaDB to a new major version, the run
  now runs `mariadb-upgrade` on its data afterwards and says so in the report; `-e el_db_upgrade=false` skips it.
  `--check` names the database servers it found and what the run will do for them. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7461775344))
- **PostgreSQL collation check after the glibc change.** EL9's glibc changes the collation version, which leaves
  text indexes to rebuild. The report lists the databases whose collation is out of date; `-e el_pg_reindex=true`
  runs `reindexdb --all` and records the new version. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7461321898))

### Improved
- **`issues.py add` says the 120-character title limit up front.** The `--title` help names it, and when an entry is
  refused the hook tells Claude to fix the input instead of reporting a script failure. ([#279](https://github.com/mhaluska/homelab-manager-skill/issues/279))

### Fixed
- **A port that comes back under a new process name is no longer missing.** MySQL replaced by MariaDB listens on
  the same port as `mariadbd`; the report now lists it in `ports_renamed` instead of `ports_missing` and
  `ports_new`. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7461321699), [#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7461775100))
- **Playbooks fail when they would run on no host.** Started outside `ansible/` (no inventory) or with a `-e target`
  that matches nothing, a playbook used to print "no hosts matched" and exit 0. Now it stops first and says why: no
  inventory, a typo, or a host the playbook leaves out. ([#281](https://github.com/mhaluska/homelab-manager-skill/issues/281))

## 0.77.5 — 2026-12-06

More accurate reports after a Rocky Linux or AlmaLinux 8 → 9 upgrade, and `issues.py fixed` names the release that
really fixed each of your reported skill issues.

### Fixed
- **Config files to review are listed again after an EL upgrade.** `review_config` stayed empty because rpm dates an
  `.rpmnew` with the package's build date. The check now uses when the file was written, so every `.rpmnew` and
  `.rpmsave` the upgrade left is listed, and older leftovers are not. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7460721125))
- **A slow service is no longer reported as a missing port.** After the restart the port check waits up to
  `el_port_wait` seconds (default 120) for the ports from before to come back, so an application that takes half a
  minute to bind its port isn't listed in `ports_missing`. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7460174455))
- **FreeIPA's `sshd_config` Include no longer hides a missing EL9 crypto policy.** On an IPA client the EL8
  `sshd_config` includes only `04-ipa.conf`; it was taken as including the whole `sshd_config.d`, so the
  `el_sshd_config=rpmnew` hint never showed. `ssh-keys-only.yml` and `sshd-settings.yml` use the same, now stricter,
  check. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266#issuecomment-7460720897))
- **`issues.py fixed` credits the right release.** When several of your reports went to the same GitHub issue, all of
  them were shown as fixed by the first release that linked it. Reports sent from now on are matched to the release
  that fixes them. ([#280](https://github.com/mhaluska/homelab-manager-skill/issues/280))

## 0.77.4 — 2026-12-06

Three fixes for Rocky Linux and AlmaLinux 8 → 9 container upgrades: SSH hardening survives the switch to the EL9
`sshd_config`, the run no longer hangs on a signed repository, and a missing `tar` is caught up front.

### Fixed
- **Switching to the EL9 `sshd_config` keeps your SSH hardening.** With `el_sshd_config=rpmnew` the EL9 defaults
  turned password logins and X11 forwarding back on until you re-ran the hardening playbooks. Now the EL8 values of
  every login setting the new file would change go to `/etc/ssh/sshd_config.d/01-hm-el8-kept.conf` and are checked
  before sshd reloads; if they don't hold, the old file comes back. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))
- **The upgrade no longer hangs on a repository that signs its metadata.** A repository with `repo_gpgcheck=1`
  (the PostgreSQL pgdg ones) made the prepare step wait forever for a "y/N" answer about its key, though the
  pre-flight had passed. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))
- **A missing `tar` is reported before anything changes.** Minimal container images have no `tar`, which the
  configuration backup needs; the run used to fail there, right after the snapshot. Now `--check` reports it with
  the `dnf install` to run. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))

## 0.77.3 — 2026-12-06

The EL upgrade pre-flight no longer stops on a vendor package that conflicts with itself.

### Fixed
- **No false file conflict for vendor packages rebuilt for EL9.** Some vendors (MongoDB's
  `mongodb-database-tools`) publish their EL8 and EL9 builds under the same name and version. The upgrade
  reinstalls these with the EL9 build, but the pre-flight's conflict test reported them as conflicting with
  themselves and asked you to remove them. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))

## 0.77.2 — 2026-12-06

Rocky Linux and AlmaLinux 8 → 9 upgrades keep your module streams' versions, work out the disk space they need, and
decide the `network-scripts` removal for you.

### Improved
- **The disk space an EL upgrade needs is worked out, not guessed.** In a container the pre-flight takes it from its
  conflict test: the download plus what the packages grow by, plus a margin. Containers with less than 3000 MB free
  no longer need `dist_upgrade_min_free_mb` to get through; setting it still replaces the computed figure.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))
- **`network-scripts` goes away without a question when it's safe.** EL9 has no `network-scripts`. The pre-flight
  lets it go when NetworkManager runs the network, and refuses with the steps to switch over when the legacy
  `network` service still brings the interfaces up. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))

### Fixed
- **Module streams keep their version through an EL upgrade.** The upgrade reset every stream, so `nodejs:20` came
  back as Node.js 16, and `postgresql:16` would have become PostgreSQL 13. Now a stream EL9 still supports is
  enabled again. A retired one, a downgrade, or an upgrade where EL9 offers streams stops the pre-flight with a
  proposal; pick one with `el_module_streams` or accept EL9's default with `el_allow_stream`. The dry run sees the
  same streams as the run. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))
- **`el_after_only` runs on a host with little free space.** The steps after the upgrade no longer stop on the
  space and pending-update checks, which only matter before it. ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))

## 0.77.1 — 2026-12-05

Faster scripts: the inventory is read once and reused between runs, and reporting a skill issue no longer waits on
tool version checks one after another.

### Improved
- **Scripts that read the inventory start faster.** The answer of `ansible-inventory` (1 to 3 s for a homelab's
  inventory) is kept in the repo's `.git` directory and reused until an inventory file, `ansible.cfg`, Ansible or an
  `ANSIBLE_*` setting changes; a dynamic inventory is always read fresh. ([#278](https://github.com/mhaluska/homelab-manager-skill/issues/278))
- **`issues.py add` and `report` are quicker.** The tool versions for the Environment block are read side by side.
  ([#278](https://github.com/mhaluska/homelab-manager-skill/issues/278))

## 0.77.0 — 2026-12-05

The security audit now tells you when an OS release or an EL runtime is past its end of support. Also: easier
certificates for the Synology audit on DSM 7.4, clearer advice on a few NAS findings, and a Proxmox guest found by
name right after it is created.

### New
- **Unsupported releases and runtimes in the security audit.** "0 pending updates" no longer looks like "supported":
  `security_audit.py` lists hosts whose OS release is past (or near) its end of support, and EL hosts with installed
  packages of a retired Application Stream such as `php:7.3`, `nodejs:20` or `python27`, or a retired Java, .NET or
  Python runtime. Use them to decide which hosts to upgrade first. ([#269](https://github.com/mhaluska/homelab-manager-skill/issues/269))
- **Pin the DSM certificate.** Set `synology_cert_sha256` to the fingerprint of the certificate DSM already has, and
  `synology_api.py` trusts exactly that one, checked before the password is sent. The NAS can then be reached by its
  address: DSM 7.4 can't create a self-signed certificate, and its default one names only `synology`.
  ([#271](https://github.com/mhaluska/homelab-manager-skill/issues/271))
- **A recipe for your own CA.** `references/security.md` shows how to make a CA and appliance certificates with
  `openssl`, limited to your home names, if you also want the browser warning gone on your devices.
  ([#272](https://github.com/mhaluska/homelab-manager-skill/issues/272))

### Improved
- **DSM 7.4 certificate steps.** The Synology reference explains *Replace certificate*, and that only
  `syno-ca-cert.pem` of DSM's export ZIP belongs in the repo, as `ca/<nas>.pem`; the rest holds private keys.
  ([#271](https://github.com/mhaluska/homelab-manager-skill/issues/271))
- **Advice on two Synology findings.** `password-policy-weak` says to decline DSM's offer to make every user change
  their password, which would stop the audit account. `hsts-off` says to turn HSTS on only when every browser trusts
  the certificate, and is not listed for a pinned one. ([#273](https://github.com/mhaluska/homelab-manager-skill/issues/273), [#274](https://github.com/mhaluska/homelab-manager-skill/issues/274))
- **Host names unlike the group.** The Synology and TrueNAS notes suggest a host name such as `nas1`, and
  `check_env.py` flags any host named like an inventory group, which makes Ansible warn on every run.
  ([#275](https://github.com/mhaluska/homelab-manager-skill/issues/275))

### Fixed
- **A CA file Git ignores is no longer silent.** The NAS, RouterOS and OPNsense scripts warn when their `ca_cert`
  points at a file Git ignores (such as `certs/x.pem`), which a fresh clone won't have; public CA certificates go
  under `ca/`. ([#270](https://github.com/mhaluska/homelab-manager-skill/issues/270))
- **A new Proxmox guest is found by name at once.** `pve_guest.py` and `pve_snapshot.py` no longer answer "No VM or
  container" for a guest created seconds ago, before Proxmox lists its name. ([#277](https://github.com/mhaluska/homelab-manager-skill/issues/277))

### Upgrading
- Run `security-audit.yml` once after updating the playbook (`init_repo.py --sync-managed`, or by hand if you
  changed it): the support findings need the release id and module streams it now collects.

## 0.76.0 — 2026-12-05

TrueNAS joins the NAS audits: a read-only check of TrueNAS 25.04 and 25.10 over its API, in the security audit and
`OVERVIEW.md`, plus dataset snapshots before an app update.

### New
- **Read-only TrueNAS audit.** `truenas_api.py info|audit` reads pools, disks and SMART, scrubs, snapshot tasks,
  backups, alerts, apps, updates and security settings with the API key of a read-only administrator, and writes
  `discovery/truenas.json` and `truenas-containers.json`. Findings can be accepted per NAS with `truenas_audit_accept`;
  only an allowlisted set of API reads is ever sent, and secrets in `get` output are masked.
  ([#276](https://github.com/mhaluska/homelab-manager-skill/issues/276))
- **TrueNAS in the security audit and the overview.** `security_audit.py` lists the TrueNAS findings in their own
  section, and `OVERVIEW.md` shows each box with its apps and audit counts.
  ([#276](https://github.com/mhaluska/homelab-manager-skill/issues/276))
- **Snapshots before a TrueNAS app update.** `truenas_api.py snapshot NAS --app A` plans snapshots of the app's
  datasets; with `--apply` and your yes it creates them with a separate key that may only take snapshots.
  ([#276](https://github.com/mhaluska/homelab-manager-skill/issues/276))

### Upgrading
- Have a TrueNAS box? Say yes to the `truenas-group` note: it adds the `truenas` group, and you create a user with
  the read-only administrator role and an API key for it (`references/windows-appliances.md`, "TrueNAS").

## 0.75.3 — 2026-12-05

Fixes to the Synology audit from its first run on a real NAS (DSM 7.4): checks DSM 7.4 answers differently no longer
pass silently, and a few findings read more clearly.

### Improved
- **Clearer storage and backup details.** An SHR pool shows SHR or SHR-2 (DSM 7.4 calls it `multiple`), and its size
  is recorded as allocated to volumes, not used. A successful backup fills `last_success`, and a stale Active Backup
  task that is scheduled asks whether the device is on at the scheduled time.
  ([#254](https://github.com/mhaluska/homelab-manager-skill/issues/254))
- **One finding when Snapshot Replication is missing.** Without the package, `snapshot-replication-missing` replaces
  a `snapshots-none-<share>` finding for every shared folder.
  ([#254](https://github.com/mhaluska/homelab-manager-skill/issues/254))
- **`synology_api.py get` shows the API list unmasked.** `SYNO.API.Info query` holds only API names, paths and
  versions, so names with "Password" or "OTP" in them are no longer hidden.
  ([#254](https://github.com/mhaluska/homelab-manager-skill/issues/254))

### Fixed
- **Administrators are found on DSM 7.4.** Its user list has no groups or 2-step verification, so no account counted
  as an administrator. The audit now reads the members of `administrators` (`SYNO.Core.Group.Member`, read-only),
  and says "not read" for 2-step verification instead of passing the check.
  ([#254](https://github.com/mhaluska/homelab-manager-skill/issues/254))
- **A missing scrub date says so.** When a pool reports no last data scrub, the audit asks
  `SYNO.Storage.CGI.Scrubbing`, and lists "data scrubbing: not read" when that has none either.
  ([#254](https://github.com/mhaluska/homelab-manager-skill/issues/254))

### Upgrading
- A NAS without Snapshot Replication: accept `snapshot-replication-missing` instead of `snapshots-none-*` if you keep
  it that way; the report lists the old key as not found any more.

## 0.75.2 — 2026-12-04

Fixes to the Rocky Linux and AlmaLinux 8 → 9 upgrade from the first real container runs: RPM Fusion moves to EL9,
and packages EL9's rpm can no longer see are caught before the upgrade instead of after it.

### Fixed
- **RPM Fusion moves to EL9 with the system.** Its repository files carry the release in the mirrorlist query
  (`?repo=free-el-updates-released-8`), so they were kept as they are, and the dry run resolved against EL8 and
  planned to remove ffmpeg. Such a URL now counts as hard-coded, and RPM Fusion's release packages are swapped
  for the EL9 ones together with `rocky-release` and `epel-release`.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))
- **The pre-flight stops on removals from other repositories.** A package installed from EPEL or a third-party
  repository that the upgrade would remove (no EL9 build there, or the repository is disabled) is listed with its
  repository and needs `el_allow_remove`, as protected packages already did.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))
- **SHA-1 signed packages no longer vanish unnoticed.** EL9's rpm skips their headers, so rpm and dnf stop seeing
  them. The pre-flight lists those the upgrade would leave as they are; with `el_allow_remove` the run removes
  them first, together with what needs them when the upgrade removes that anyway. Afterwards they are reported
  in `hidden_from_rpm`, and rpm's warnings no longer end up in the package lists.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))
- **The after-upgrade report finds every EL8 leftover.** Module builds (`module+el8…`) count as EL8 packages, so
  `el_cleanup=true` removes `python36` and the `python2-*-wheel` packages. A key named for EL 8 (RPM Fusion's) is
  removed with the other EL8 keys, and each leftover shows what still needs it, so it's clear which ones can't be
  removed alone. The result now says `disabled` for a repository file that was only switched off.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))

### Upgrading
- `init_repo.py --sync-managed` updates `dist-upgrade-el.yml` and `tasks/el-upgrade.sh`.

## 0.75.1 — 2026-12-04

A fix to 0.75.0: the RouterOS CA certificates it asks you to commit can now be committed, and so can any other
public CA certificate under `ca/`.

### Fixed
- **Public CA certificates under `ca/` can be committed.** The pre-commit hook refused every `*.pem`, so the
  `ca/routeros/<host>.pem` files 0.75.0 asks you to commit were blocked. Under `ca/` the hook now checks the staged
  file: certificates only pass, and a private key there is refused whatever its name. `.gitignore` keeps every
  `ca/**/*.pem`, not only RouterOS's. ([#268](https://github.com/mhaluska/homelab-manager-skill/issues/268))

### Upgrading
- `init_repo.py --sync-managed` replaces an unedited `scripts/git-hooks/pre-commit` and changes `.gitignore`'s
  `!ca/routeros/*.pem` to `!ca/**/*.pem`. A hook you edited by hand needs the new `ca/` check merged in.

## 0.75.0 — 2026-12-04

Release upgrades get much safer: Rocky Linux and AlmaLinux 8 move to 9, and Debian upgrades take third-party
repositories along and check known pitfalls first. Also new: a Synology NAS audit, deeper RouterOS checks, and scans
that understand macOS Local Network privacy.

### New
- **Upgrade Rocky Linux and AlmaLinux 8 to 9.** `playbooks/dist-upgrade-el.yml` upgrades one host per run: LXC
  containers with `dnf distro-sync`, VMs with leapp/ELevate. `--check` is a read-only pre-flight with a real dry run
  against the EL9 repositories; the run snapshots first and can be resumed. RHEL is not covered.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))
- **Clean-up after an EL upgrade.** The same playbook lists packages still built for EL8, rpmnew files, old GPG keys
  and the inventory group to move the host to. `-e el_cleanup=true` removes the known leftovers, and
  `-e el_sshd_config=rpmnew` switches to the EL9 sshd configuration.
  ([#266](https://github.com/mhaluska/homelab-manager-skill/issues/266))
- **Third-party repositories follow the Debian release upgrade.** `-e foreign_sources=upgrade` points each
  third-party source at the new release when its repository has one and switches the others off
  (`-e foreign_fallback=keep` leaves them). Raspberry Pi OS moves to `archive.raspberrypi.com` for trixie.
  ([#262](https://github.com/mhaluska/homelab-manager-skill/issues/262), [#264](https://github.com/mhaluska/homelab-manager-skill/issues/264))
- **Known release pitfalls are checked before a Debian upgrade.** For trixie, `/etc/sysctl.conf` settings move to
  `/etc/sysctl.d/99-local.conf`, and Debian's `docker-compose` next to Docker's plugin is refused unless
  `-e remove_conflicting=docker-compose`, with a list of what still calls it.
  ([#263](https://github.com/mhaluska/homelab-manager-skill/issues/263), [#265](https://github.com/mhaluska/homelab-manager-skill/issues/265))
- **Read-only Synology NAS audit.** Put a NAS in the new `synology` group and `synology_api.py audit` reads model,
  DSM version, pools, disks and containers for OVERVIEW.md, plus findings on updates, disks, exposure, accounts,
  2FA, certificates, backups and snapshots for the security audit. DSM has no read-only admin, so it needs a
  dedicated admin account. ([#254](https://github.com/mhaluska/homelab-manager-skill/issues/254))
- **The RouterOS audit checks firewall structure, accounts, Wi-Fi and time.** `routeros_audit.py` flags a WAN list
  holding a bridge port, an input chain with no final drop, accepts with no limit, extra `full` users, unused
  accounts, Wi-Fi networks sharing a key, WPA1/TKIP and a disabled NTP client. Wi-Fi keys are never read.
  ([#255](https://github.com/mhaluska/homelab-manager-skill/issues/255))
- **`check_env.py` checks macOS Local Network access.** It reads the setting of the app Claude runs in and warns
  when it is off or was never asked, which blocks scans and SSH to your own network. It sends nothing.
  ([#253](https://github.com/mhaluska/homelab-manager-skill/issues/253))
- **Rewrite one-line Zabbix object lists as readable YAML.** `zabbix_api.py format-objects [--dry-run]` rewrites
  `objects` kinds that an older version wrote as one huge line, one entry per item; data and other lines stay the
  same. ([#257](https://github.com/mhaluska/homelab-manager-skill/issues/257))

### Improved
- **A release upgrade no longer silently drops agents from third-party repositories.** The Debian simulation stops
  if a package installed only from a third-party repository would be removed (`-e allow_remove=pkg,…` when you mean
  it). Removals Debian makes on purpose, such as `polkitd-pkla`, no longer stop it.
  ([#262](https://github.com/mhaluska/homelab-manager-skill/issues/262))
- **Kernel settings are checked after a Debian upgrade.** sysctl values set in `/etc` must match what they were
  before, and `*.dpkg-bak` / `*.dpkg-old` files are listed for review.
  ([#263](https://github.com/mhaluska/homelab-manager-skill/issues/263))
- **The scanning Mac is no longer an unknown device.** Scans mark the Mac's own addresses (`this_host`), and
  drift.md and OVERVIEW.md list them as "this Mac (scanner)", including earlier DHCP addresses.
  ([#250](https://github.com/mhaluska/homelab-manager-skill/issues/250))
- **Device types stay current for hosts a scan doesn't reach.** Each scan guesses the type of every host of the
  site again, so a fixed heuristic also relabels hosts marked missing.
  ([#252](https://github.com/mhaluska/homelab-manager-skill/issues/252))
- **`init-config --with` leaves the rest of your Zabbix config alone.** Kinds added to `zabbix/config.yaml` are
  written one entry per item, every other line and comment stays as it was, and the run lists what it added.
  ([#257](https://github.com/mhaluska/homelab-manager-skill/issues/257))
- **A security report you wrote by hand can be adopted.** `security_audit.py --report --adopt` writes a fresh draft
  and keeps your whole earlier report below it; the exit-5 refusal now suggests it.
  ([#256](https://github.com/mhaluska/homelab-manager-skill/issues/256))

### Fixed
- **needrestart no longer kills a release upgrade halfway.** Debian and Ubuntu upgrades run with needrestart
  suspended, and the Debian upgrade runs from `/root/hm-dist-upgrade.sh`, which you can run again after a failure.
  ([#261](https://github.com/mhaluska/homelab-manager-skill/issues/261))
- **RouterOS 7.24 service limits are no longer reported as "any address".** `routeros_api.py` and
  `routeros_audit.py` read `available-from` as well as `address`, and `plan` treats the two as one.
  ([#260](https://github.com/mhaluska/homelab-manager-skill/issues/260))
- **`routeros-api-setup.yml` settles after a correct apply.** Groups no longer plan as changed on every run, ranges
  read back right on 7.21 and 7.24 however long, and `ca/routeros/` is created and can be committed.
  ([#259](https://github.com/mhaluska/homelab-manager-skill/issues/259))
- **Names with spaces work in the RouterOS playbooks.** Certificate, user, group and interface-list names are
  quoted and escaped in RouterOS commands. ([#258](https://github.com/mhaluska/homelab-manager-skill/issues/258))
- **A scan blocked by Local Network privacy no longer marks hosts missing.** The result is flagged unreliable, and
  the hint names the blocked app, the Settings entry and the restart it needs.
  ([#253](https://github.com/mhaluska/homelab-manager-skill/issues/253))
- **The Local Network hint suggests `/usr/bin/python3` only when it would help.** Under Apple's Python it points
  at the app instead. ([#251](https://github.com/mhaluska/homelab-manager-skill/issues/251))
- **Rudder migration reads node compliance again.** `cm_migrate.py rudder read` asked Rudder for a node called
  "compliance". ([#267](https://github.com/mhaluska/homelab-manager-skill/issues/267))

### Upgrading
- `init_repo.py --sync-managed` updates the changed playbooks and adds `!ca/routeros/*.pem` to `.gitignore`.
- Upgrade notes offer the EL upgrade playbook, the Synology group, and a one-time `format-objects` run when
  `zabbix/config.yaml` has one-line object lists.
- A hand-written `discovery.ignore_unmanaged` entry for the scanning Mac is no longer needed; it still wins if kept.

## 0.74.1 — 2026-12-04

Follow-up fixes to 0.74.0: read-only commands from pipx-installed tools run without a prompt, and every
configuration role now passes its own tests on Debian, Ubuntu and Rocky Linux.

### Fixed
- **Reads through pipx-installed tools no longer prompt.** A tool installed with `pipx` (for example
  `ansible-core`, linked from `~/.local/bin`) now counts as an installed program, like one from Homebrew, so its
  read-only commands are auto-allowed. ([#244](https://github.com/mhaluska/homelab-manager-skill/issues/244))
- **`hm_mac` leaves AppArmor alone in containers.** An LXC or Docker guest uses the host's kernel and profiles, so
  the role now reports that and changes nothing there; on EL, where AppArmor isn't packaged, it skips it too.
  ([#249](https://github.com/mhaluska/homelab-manager-skill/issues/249))
- **The role tests run in CI.** Molecule checks for all 17 configuration roles now pass on Debian 12 and 13, Ubuntu
  24.04 and Rocky Linux 9; the `hm_logging` README notes that Ubuntu's `/var/log` needs `su root syslog` in a
  logrotate entry. ([#249](https://github.com/mhaluska/homelab-manager-skill/issues/249))

## 0.74.0 — 2026-12-04

Your homelab as code, much further: Linux hosts get desired state and a compliance report, MikroTik routers and every
Zabbix object become data with a plan before each change, and anything that only reads now runs without a prompt.

### New
- **Linux configuration as data.** 17 roles cover users, sudo and SSH keys, packages and repositories, services and
  timers, time, DNS, kernel settings, locale, logging, automatic updates, managed files, host firewall, fail2ban,
  hardening, certificates, SELinux/AppArmor, storage and backups. `playbooks/config.yml` applies only the setting
  classes `ansible/ownership.yml` gives the skill, so it never fights another tool. ([#249](https://github.com/mhaluska/homelab-manager-skill/issues/249))
- **See what drifted before you apply.** `config_plan.py` runs the configuration in check mode, shows hosts ×
  changed settings with risky ones marked, and writes `discovery/compliance.json`; the drift report and
  `OVERVIEW.md` show it. `scheduled_check.py --config-check` runs it daily, with opt-in enforcement per class. ([#249](https://github.com/mhaluska/homelab-manager-skill/issues/249))
- **Move off Rudder.** `cm_migrate.py rudder` reads Rudder's rules and directives with a read-only token, turns them
  into Ansible data with the current values, compares compliance on both sides and lists the hand-over steps per
  batch; `references/config-management.md` covers Puppet, Salt, Chef and CFEngine by hand. ([#249](https://github.com/mhaluska/homelab-manager-skill/issues/249))
- **MikroTik routers as code.** `routeros_api.py` keeps RouterOS 7 configuration in `routeros/<host>.yaml` over the
  REST API: `plan` marks removals, rule order and anything on your management path; `apply` arms an on-device
  rollback that restores the old config unless the change verifies. `export` starts the data from what the router
  has, `backup` keeps a redacted `/export` in Git, and `drift` feeds the drift report. ([#248](https://github.com/mhaluska/homelab-manager-skill/issues/248))
- **One-time REST setup and commands for the rest.** `routeros-api-setup.yml` enables `www-ssl` with a certificate,
  limited to your management networks, with read-only and write API users. `routeros-command.yml` runs read-only
  commands on RouterOS 6 or paths REST lacks directly, and any other command only after your yes. ([#248](https://github.com/mhaluska/homelab-manager-skill/issues/248))
- **Every Zabbix object in `zabbix/config.yaml`.** Dashboards (with sharing and a generated per-site overview),
  maps, images, icon maps, value maps, scheduled reports, proxies and proxy groups, settings and housekeeping, global
  scripts, connectors, event correlation and host-level items, triggers, graphs and discovery rules, all under
  `objects:` with a plan first. `init-config --with …` brings the current state in so the first plan is empty. ([#247](https://github.com/mhaluska/homelab-manager-skill/issues/247))
- **Zabbix users, roles and API tokens, if you opt in.** With `zabbix.manage_access: true` the repo also manages
  users, user groups, roles, tokens, authentication, LDAP/SAML and MFA. The account running the apply and the last
  Super admin are protected, and new token values go to the keychain, never to Git. ([#247](https://github.com/mhaluska/homelab-manager-skill/issues/247))
- **Ask Zabbix anything, read-only.** `zabbix_api.py get`, `history`, `trends`, `events`, `alerts` and `auditlog`
  answer questions like "what was the CPU on X yesterday" without a script; `groups` shows each host group with its
  hosts, rights and everything that refers to it before you move or rename it. ([#244](https://github.com/mhaluska/homelab-manager-skill/issues/244)) ([#247](https://github.com/mhaluska/homelab-manager-skill/issues/247))
- **One-off reads on OPNsense and Proxmox.** `opnsense_api.py get FW PATH` and `proxmox_inventory.py get PATH` make
  one masked, capped GET with the read-only key, so no scratch script needs a secret. ([#244](https://github.com/mhaluska/homelab-manager-skill/issues/244))
- **OPNsense rules, plugin removal and server groups.** `opnsense_api.py rules` saves the names and counts of filter
  rules, aliases and NAT rules (never their contents); `package remove` takes a plugin away after a backup and refuses
  HAProxy on a load balancer or the agent of a monitored firewall without `--critical-ok`; `haproxy-state --match`
  drains or readies every matching server and refuses to take a whole backend down. ([#243](https://github.com/mhaluska/homelab-manager-skill/issues/243))

### Improved
- **Everything that only reads runs without a prompt.** With `permissions.auto_allow_readonly: true` that now covers
  every read-only mode of the skill's scripts (also with keychain secrets, such as `plan --admin`), local reads and
  pipelines, `--check` runs of playbooks that change nothing in check mode, and reads over SSH, Ansible and kubectl on
  your inventory hosts. Anything that changes something, or would print or send a secret, still asks. ([#244](https://github.com/mhaluska/homelab-manager-skill/issues/244))
- **New Zabbix groups get their rights.** Creating host and template groups uses the admin token, and a new subgroup
  gets the user-group rights of its parent, shown per user group in the plan, so moved hosts stay visible. ([#245](https://github.com/mhaluska/homelab-manager-skill/issues/245))
- **The security audit names its fix.** Each host finding says which configuration class and variable fixes it. ([#249](https://github.com/mhaluska/homelab-manager-skill/issues/249))
- **OPNsense tells you which privilege is missing.** When the read-only key can't read something, `info`, `audit`
  and `rules` print the exact privilege and where to add it in the web UI. ([#243](https://github.com/mhaluska/homelab-manager-skill/issues/243))

### Fixed
- **OPNsense 26.x firewalls get their role back.** The filter state is read from pf's live counters, since 26.x no
  longer reports it, so a firewall shows as firewall, haproxy or router again instead of `unknown`; when it still
  can't be decided, "not read" says why. ([#242](https://github.com/mhaluska/homelab-manager-skill/issues/242))
- **Zabbix group creation no longer fails halfway.** A plan that creates host or template groups needs
  `plan --admin` and says so, instead of an apply that stopped at the first group. ([#245](https://github.com/mhaluska/homelab-manager-skill/issues/245))
- **Zabbix actions settle after apply.** Action conditions and operations are compared in any order, so Zabbix
  storing them in its own order no longer shows a change on every plan. ([#246](https://github.com/mhaluska/homelab-manager-skill/issues/246))

### Upgrading
- Opt-in notes, each with your yes: copy the configuration roles, `playbooks/config.yml` and `ansible/ownership.yml`
  (every class set to `none`, so nothing changes until you hand a class to the skill) and add the OS-family groups
  to `hosts.yml`; set up the RouterOS REST API; turn on `zabbix.manage_access`; add the optional
  `config_management` section; give the OPNsense read-only user the extra privileges `rules` uses.
- Run `ansible-galaxy collection install -r requirements.yml` for the new `community.crypto` and `devsec.hardening`.
- Zabbix plans that create groups now need `plan --admin` under `with_secrets.py zabbix-ro zabbix-admin`.

## 0.73.0 — 2026-12-03

Encrypted Zabbix agents as code, OPNsense firewalls over their API, a safer move to Agent 2, and a clean way to
forget destroyed guests.

### New
- **Manage OPNsense firewalls through their API.** `opnsense_api.py` reads the version, pending updates, plugins,
  CARP and each box's role, and keeps `config.xml` backups outside Git. With `--apply` and your yes it sets the
  Zabbix agent, drains or readies a HAProxy server, installs firmware updates and adds plugins. Each firewall gets
  a read-only and a write API user; TLS is always verified, and firewall rules are never touched. ([#235](https://github.com/mhaluska/homelab-manager-skill/issues/235))
- **OPNsense findings in the security audit.** `opnsense_api.py audit` flags pending updates, ACME certificates that
  expired or stopped renewing, HAProxy backends with dead or down servers, an unencrypted Zabbix agent, an API key
  with more rights than it needs and a missing backup; `security_audit.py` and `OVERVIEW.md` list them, and they
  can be accepted like other findings. ([#235](https://github.com/mhaluska/homelab-manager-skill/issues/235))
- **Set agent PSK encryption on the Zabbix server from `zabbix/config.yaml`.** A new `encryption: {connect, accept,
  psk_identity, psk_secret}` key on hosts, profiles or `defaults` sets how Zabbix talks to each agent, and a
  top-level `autoregistration:` does the same for agents that register themselves (`plan --admin`). The PSK comes
  from a keychain secret and never shows in a plan; `plan --rotate-psk` writes it again after a change. ([#230](https://github.com/mhaluska/homelab-manager-skill/issues/230))
- **A step-by-step PSK rollout that doesn't break checks.** `references/monitoring.md` "Encrypt agents with PSK"
  lets the server accept both while agents move over, then switches to PSK only; the audit finding
  `zabbix-agent-unencrypted` points there. ([#230](https://github.com/mhaluska/homelab-manager-skill/issues/230))
- **Forget a destroyed guest.** `forget_host.py NAME|IP` drops it from `discovery/network.json`, `security.json` and
  `updates.json` and lists the files that still name it; `--dry-run` only lists. The security audit leaves out
  hosts that are gone from the Ansible inventory and says so. ([#240](https://github.com/mhaluska/homelab-manager-skill/issues/240))
- **Store secrets of any length.** `check_env.py --store NAME` asks for the value twice without echo, checks its
  format and writes it to the keychain without the keychain prompt's 128-character limit, which silently cut longer
  tokens. Setup and docs now use it. ([#237](https://github.com/mhaluska/homelab-manager-skill/issues/237))
- **Per-VM DNS in OpenTofu.** `vms` entries take `dns_servers` and `dns_domain`; before, they were silently
  ignored and every VM got the defaults. ([#239](https://github.com/mhaluska/homelab-manager-skill/issues/239))

### Improved
- **Agent 2 migration stops before it breaks.** The role checks, also in `--check`, the UserParameters Agent 2
  would refuse: keys its plugins already have (`docker.*`, `mysql.*`, …, and loadable plugins when installed) and
  lines over 2048 bytes. It stops before any change and names the line. ([#233](https://github.com/mhaluska/homelab-manager-skill/issues/233))
- **Short technical issue titles pass.** The English check judges a title only by signs of another language, so a
  terse title such as `with_secrets.py BrokenPipeError with head` is accepted. ([#236](https://github.com/mhaluska/homelab-manager-skill/issues/236))
- **"Seen again" comments say only what's new.** `issues.py report` compares with the issue and its comments and
  sends only the details they lack. ([#241](https://github.com/mhaluska/homelab-manager-skill/issues/241))

### Fixed
- **Every carried UserParameter works.** The Agent 2 role wrote the classic agent's UserParameters into one line
  joined by a literal `\n`, so only the first key existed. They are one per line now, and the run checks the
  count. ([#234](https://github.com/mhaluska/homelab-manager-skill/issues/234))
- **No "not carried over" for lines you decided.** AllowKey/DenyKey and other risky lines you set in
  `zabbix_agent_extra` count as decided, and keys Agent 2 already has are not carried again. ([#231](https://github.com/mhaluska/homelab-manager-skill/issues/231))
- **No TLS findings for a switched-off classic agent.** After a move to Agent 2, the audit skips an agent that
  neither runs nor starts at boot. ([#232](https://github.com/mhaluska/homelab-manager-skill/issues/232))
- **`with_secrets.py … | head` exits quietly.** A reader that goes away no longer gives a `BrokenPipeError`
  traceback. ([#238](https://github.com/mhaluska/homelab-manager-skill/issues/238))

### Upgrading
- `init_repo.py --sync-managed` replaces the unedited `zabbix_agent2` role and `security-audit.yml`.
- Hosts moved to Agent 2 with 0.72.0 got only their first UserParameter: run
  `ansible-playbook playbooks/zabbix-agent2.yml -l <hosts> --check --diff`, then without `--check`.
- OpenTofu repos from before 0.73.0 need the per-VM DNS lines in `tofu/environments/*/main.tf` and
  `variables.tf`; the upgrade notes show them.
- Repos that already mention OPNsense get an opt-in note: list the firewalls under `appliances.opnsense` in
  `homelab.yaml` and store their API keys as `opnsense-<name>-ro` / `-rw` with `check_env.py --store`.

## 0.72.0 — 2026-12-03

Safer sshd fixes beyond keys-only logins, shorter accept lists, Zabbix MFA that understands single sign-on, and
fixes for scans and audits across several sites.

### New
- **Other sshd settings, the safe way.** `sshd-settings.yml` applies the `sshd_settings` map from group_vars or
  host_vars (e.g. `X11Forwarding: "no"`) as a drop-in read before the distribution's files, so EL9's
  `50-redhat.conf` no longer wins. Like `ssh-keys-only.yml` it checks `sshd -T` first and rolls back unless a fresh
  key login works; login and listening settings stay out of it. ([#227](https://github.com/mhaluska/homelab-manager-skill/issues/227))
- **Accept a family of findings at once.** Accept lists take patterns such as `sudo-nopasswd-*`; the report shows
  which pattern accepted a finding. A pattern never accepts a high or critical finding. ([#222](https://github.com/mhaluska/homelab-manager-skill/issues/222))
- **Zabbix user groups in `config.yaml`.** `objects.usergroup` sets an existing group's frontend access and MFA
  (Zabbix 7.0+), planned and applied like everything else; turning off frontend access for a group with a Super
  admin needs `confirm: true`. ([#224](https://github.com/mhaluska/homelab-manager-skill/issues/224))

### Improved
- **Zabbix MFA checks that know about single sign-on.** With SAML on, the audit no longer asks for MFA you get from
  your identity provider; it flags groups whose password logins skip SSO without MFA, and names the IdPs whose MFA
  you check by hand. ([#225](https://github.com/mhaluska/homelab-manager-skill/issues/225))
- **Patching refreshes the security audit.** After a patch run the audit is brought up to date, and `OVERVIEW.md`
  says when a host's audit is older than its update check. ([#221](https://github.com/mhaluska/homelab-manager-skill/issues/221))
- **Autoremove keeps Ansible's Python.** `check-updates.yml` and `patch-linux.yml` find the package of the Python
  Ansible uses on each host and never let autoremove remove it (e.g. `python3.12` on EL8). ([#229](https://github.com/mhaluska/homelab-manager-skill/issues/229))

### Fixed
- **Scans pick the right site.** Without `--site`, `nmap_scan.py` works out the site from the targets' addresses
  and stops with a clear message when they are shared, outside every site or spread over several. ([#226](https://github.com/mhaluska/homelab-manager-skill/issues/226))
- **Parallel scans no longer clash.** Each scan writes its own raw nmap file, and unreadable nmap output stops the
  merge instead of crashing it. ([#228](https://github.com/mhaluska/homelab-manager-skill/issues/228))
- **No false "stale accept" hints.** A host accept that a Proxmox finding for that guest uses is no longer listed
  as unused. ([#223](https://github.com/mhaluska/homelab-manager-skill/issues/223))

### Upgrading
- `init_repo.py --sync-managed` adds `sshd-settings.yml`, `tasks/sshd-dropin.yml` and `tasks/python-package.yml`
  and replaces unedited `check-updates.yml`, `patch-linux.yml` and `ssh-keys-only.yml`; edited ones get a note.
- On EL8, `dnf mark install python3.12` keeps the interpreter even when you run `dnf autoremove` by hand.

## 0.71.1 — 2026-12-01

Keeps Python's cache of the new Ansible timing plugin out of your repo.

### Fixed
- **No `__pycache__` from the timing plugin.** Ansible caches `ansible/callback_plugins/hm_timing.py` in a
  `__pycache__/` folder next to it; the repo's `.gitignore` now ignores it, and `init_repo.py` never copies such a
  cache from the plugin into a repo. ([#220](https://github.com/mhaluska/homelab-manager-skill/issues/220))

### Upgrading
- `init_repo.py --sync-managed` adds `__pycache__/` to your `.gitignore`.

## 0.71.0 — 2026-12-01

Faster patching of mixed Linux fleets, and a timing summary that shows where a long run spent its time.

### New
- **Timing summary after long Ansible runs.** Every run that takes a minute or more ends with one line per host:
  its batch, start and end, how long it worked and how long it waited for the rest of its batch, and its slowest
  steps. It shows which host or step paced a patch run. ([#220](https://github.com/mhaluska/homelab-manager-skill/issues/220))

### Improved
- **Patch batches grouped by OS family.** With batches larger than one host, `patch-linux.yml` patches the targets
  family by family (inventory order within each), so a batch no longer runs the RHEL update and then the Debian
  update one after the other. Batches still wait for their slowest host, so the first failure still stops the run.
  ([#220](https://github.com/mhaluska/homelab-manager-skill/issues/220))

### Upgrading
- `init_repo.py --sync-managed` replaces an unedited `ansible.cfg` and `patch-linux.yml` and adds
  `ansible/callback_plugins/hm_timing.py`; edited ones get a note saying what to copy.

## 0.70.0 — 2026-12-01

One current security audit report per site, accepted findings for a whole group in one line, and fixes for the
keys-only SSH playbook and the privileged-to-unprivileged LXC check found on real runs.

### Improved
- **One current audit report per site.** `security_audit.py --report` now writes `docs/security-audit-<site>.md`
  (`docs/security-audit.md` with one site) instead of a new dated file each run; without `--site` it updates every
  site's file. Each run keeps your notes, the date is in the heading and Git keeps the history; OVERVIEW.md links
  every site's report. ([#219](https://github.com/mhaluska/homelab-manager-skill/issues/219))
- **Accepting a finding for a whole group.** A `security_audit_accept_<name>` var, e.g. `security_audit_accept_linux:
  [no-auto-updates]` in `group_vars/linux.yml`, adds to every host's accepted findings even where a host has its own
  list, and hosts without that finding aren't listed as stale. ([#218](https://github.com/mhaluska/homelab-manager-skill/issues/218))
- **More blockers in the unprivileged LXC check.** `lxc-unprivileged-check.yml` lists device nodes outside `/dev`
  (they make an unprivileged restore fail), a kernel NFS server in the container and mount points without
  `backup=1`; `references/proxmox.md` says what to do about each and describes an in-place conversion for
  containers too big to back up. ([#212](https://github.com/mhaluska/homelab-manager-skill/issues/212)), ([#217](https://github.com/mhaluska/homelab-manager-skill/issues/217))

### Fixed
- **`ssh-keys-only.yml` on Debian 12/13 and EL9.** On hosts with `sshd_config.d` it now tests, reloads and verifies
  sshd after writing the drop-in, and the final check for a client without a key no longer fails on every run.
  ([#211](https://github.com/mhaluska/homelab-manager-skill/issues/211))
- **Loopback services behind dual-stack sockets.** A Java service bound to `127.0.0.1` (shown as `::ffff:127.0.0.1`)
  is no longer reported as listening on the network. ([#214](https://github.com/mhaluska/homelab-manager-skill/issues/214))
- **Shell redirections after `ssh_probe.py`.** The guard no longer refuses `ssh_probe.py web01 2>&1 | tail` as an
  unknown scan target. ([#213](https://github.com/mhaluska/homelab-manager-skill/issues/213))
- **IPv6 addresses in issue reports.** `issues.py report` redacts an IPv6 address whole, leaves loopback and other
  generic addresses alone, and `--keep` works for them. ([#215](https://github.com/mhaluska/homelab-manager-skill/issues/215))
- **Pre-patch snapshot names.** `references/patching.md` gives the exact name, `prepatch-YYYYMMDD`, and
  `patch-linux.yml`'s result line names the snapshot it took. ([#216](https://github.com/mhaluska/homelab-manager-skill/issues/216))

### Upgrading
- `init_repo.py --sync-managed` replaces the unedited playbooks. A repo with dated audit reports gets a note to move
  the newest one of each site to `docs/security-audit-<site>.md` (with your yes); a repo that repeats an accepted
  key in many host files gets a note to move it into one group var.

## 0.69.0 — 2026-12-01

Safe fixes for two common audit findings (password SSH logins and privileged LXC containers), audit reports you can
refresh after fixing things, and a set of smaller fixes from real runs.

### New
- **A safe keys-only SSH fix.** `playbooks/ssh-keys-only.yml -e target=<host>` turns off password and
  keyboard-interactive logins: a drop-in that wins over FreeIPA's and cloud-init's, or the top of `sshd_config` on
  EL8. It stops if an account would lose SSH access, handles socket-activated sshd, and rolls back if a fresh
  connection can't log in. ([#203](https://github.com/mhaluska/homelab-manager-skill/issues/203))
- **Moving a privileged LXC container to unprivileged.** The read-only `playbooks/lxc-unprivileged-check.yml` lists
  what the conversion changes (NFS mounts, devices, ids above 65535, directory users, Docker networks, image
  digests, volumes), and `references/proxmox.md` walks through the conversion and its rollback. ([#208](https://github.com/mhaluska/homelab-manager-skill/issues/208))
- **Refreshing today's audit report.** `security_audit.py --report --refresh` regenerates the report after fixes
  and keeps your evidence and follow-up notes; "since the last audit" still compares with the audit before. A run
  without `--report` tells you when today's report is out of date. ([#205](https://github.com/mhaluska/homelab-manager-skill/issues/205))

### Improved
- **Probing a managed host by name.** `ssh_probe.py web01` works for inventory hosts whose `ansible_host` is an IP,
  and the guard checks that address against your authorized ranges. ([#204](https://github.com/mhaluska/homelab-manager-skill/issues/204))
- **Backups after mount point changes.** The LXC check also finds files in the root filesystem under a mount path,
  which make snapshot backups fail, and leftover `@vzdump` snapshots; the reference says to run one backup before
  deleting the old one. ([#210](https://github.com/mhaluska/homelab-manager-skill/issues/210))

### Fixed
- **Discovery playbooks with `--limit`.** `docker-containers.yml`, `bmc-info.yml` and `qnap-containers.yml` now write
  their results when run for a single host, instead of silently skipping the write. ([#209](https://github.com/mhaluska/homelab-manager-skill/issues/209))
- **Maintenance window names.** `zabbix_api.py maintenance start/stop --name` accepts the name with or without the
  `homelab-manager` prefix, as `list` shows it, and never doubles it. ([#207](https://github.com/mhaluska/homelab-manager-skill/issues/207))
- **No Python hint for hosts already set up.** `ssh_probe.py` checks the inventory's `ansible_python_interpreter`
  before telling you to set one. ([#206](https://github.com/mhaluska/homelab-manager-skill/issues/206))
- **Upgrade notes print working Zabbix commands.** They run `zabbix_api.py` under `with_secrets.py` with your
  repo's secret names. ([#202](https://github.com/mhaluska/homelab-manager-skill/issues/202))

### Upgrading
- `init_repo.py --sync-managed` replaces unedited playbooks and offers the two new ones. A repo with its own
  `ssh-keys-only.yml` gets the diff to the template: it uses the same drop-in name and host var.

## 0.68.0 — 2026-11-28

Safer patching on standalone Proxmox nodes and clearer reboots, a baseline for new LXC containers, Zabbix
maintenance windows for whole group trees, and a handful of fixes for multi-site setups.

### New
- **A baseline for new LXC containers.** `playbooks/lxc-baseline.yml` brings a container made from a stock
  template to the state of a VM from your templates: packages updated, SSH, sudo and Python installed, your admin
  user and keys, root keys, sshd hardening and automatic updates from `homelab.yaml`. It works through `pct exec`
  on the node, so the container needs no SSH yet. ([#191](https://github.com/mhaluska/homelab-manager-skill/issues/191))
- **Maintenance windows for a group and everything under it.** `zabbix_api.py maintenance start --groups G`
  mutes every host in G and its subgroups, and `zabbix.site_groups` lets a standalone node's patch run mute its
  whole site. The report flags hosts filed under another site's groups. ([#196](https://github.com/mhaluska/homelab-manager-skill/issues/196))
- **Reboot instead of restarting stale services.** `ansible.reboot_on_stale_services: true` makes `patch-linux.yml`
  reboot a host whose services still run old libraries, rather than restarting them one by one. ([#199](https://github.com/mhaluska/homelab-manager-skill/issues/199))

### Improved
- **Every reboot says why.** `patch-linux.yml` names the reason (kernel, `reboot=always`, stale services) per host,
  runs a host's `pre_reboot_command` first and waits its `reboot_timeout`, for hosts such as Kubernetes nodes
  that take long to shut down. ([#198](https://github.com/mhaluska/homelab-manager-skill/issues/198))
- **Template imports with the everyday token.** `zabbix_api.py template-import` now uses the read-write token and
  asks for `--admin` only when the file brings a template group Zabbix doesn't have yet. ([#201](https://github.com/mhaluska/homelab-manager-skill/issues/201))
- **A disk cache setting for ISO templates.** `templates.disk_cache` in `homelab.yaml` (per site too) sets the
  build disk's cache mode, so you no longer edit `variables.pkr.hcl`. ([#193](https://github.com/mhaluska/homelab-manager-skill/issues/193))
- **Checking a new VM the way Ansible will.** The create-VM steps log in as the inventory's user and finish with
  an Ansible ping. ([#200](https://github.com/mhaluska/homelab-manager-skill/issues/200))

### Fixed
- **Patching a node no longer cuts off its own connection.** `patch-proxmox-node.yml` refuses to stop the guest
  your SSH session runs through (such as a router VM on a standalone node), keeps guests listed in
  `pve_keep_running` up until the reboot, and stops with recovery steps if the node can't be reached
  afterwards. ([#195](https://github.com/mhaluska/homelab-manager-skill/issues/195))
- **`packer_vars.py --all` with a site that builds no templates.** Such a site is skipped with a note instead of
  failing the whole run. ([#194](https://github.com/mhaluska/homelab-manager-skill/issues/194))
- **`pve_guest.py` finds guests on other sites.** It takes the site from the inventory, and a guest it can't find
  gets a hint to pass `--site`. ([#197](https://github.com/mhaluska/homelab-manager-skill/issues/197))
- **Clearer "not fixed yet" for skill issues.** `issues.py fixed` tells "nothing reported is open" apart from
  "open, but not fixed by the installed release", and names unreported entries. ([#192](https://github.com/mhaluska/homelab-manager-skill/issues/192))

### Upgrading
- `init_repo.py --sync-managed` replaces unedited playbooks and suggests the rest: copying `lxc-baseline.yml`, moving
  a hand-set ISO `disk_cache` into `homelab.yaml`, and filling `zabbix.site_groups` on multi-site setups.
- A standalone node whose router or VPN guest carries your SSH path needs `pve_keep_running: [<vmid>]` in its
  host_vars; `pve_node_plan.py` points it out.

## 0.67.0 — 2026-11-28

Template builds grow up: their settings live in `homelab.yaml`, they can tag a VLAN and add root keys, and Debian
and Rocky can now be built straight from the installer ISO onto LVM. Plus cleaner drift reports and token checks.

### New
- **Debian and Rocky templates from the installer ISO, on LVM.** `packer/debian-iso` (preseed) and
  `packer/rocky-iso` (kickstart, Rocky 9 and 10) install onto LVM with a fixed root and swap size; clones grow
  the volume group with their disk. Disk layout, mirrors, ISO storage and time zone are `templates` keys.
  ([#186](https://github.com/mhaluska/homelab-manager-skill/issues/186))
- **Root access and your own build steps.** `templates.root_ssh_keys` puts root keys into new templates, and a
  root password hash can come from the keychain. Scripts you drop into `packer/linux/scripts/site.d/` run in every
  build and are never replaced by the skill. ([#181](https://github.com/mhaluska/homelab-manager-skill/issues/181))
- **A check of each Proxmox token's rights.** `check_env.py` now asks Proxmox what the provisioning token may do
  and names any missing right, such as `VM.GuestAgent.Audit` on Proxmox VE 9. ([#185](https://github.com/mhaluska/homelab-manager-skill/issues/185))

### Improved
- **Packer site files come from `homelab.yaml`.** The new `packer_vars.py` writes every build's
  `site.pkrvars.hcl` (one per site with several sites) and stops with the reason when a value would make Packer
  fail. New keys: build node and storage, the build VM's VLAN tag and DNS server, CPU type. ([#182](https://github.com/mhaluska/homelab-manager-skill/issues/182), [#189](https://github.com/mhaluska/homelab-manager-skill/issues/189))
- **Each site uses its own build network.** A site other than the default one must set its own
  `sites[].templates.build_network`; the top-level one no longer leaks into it. ([#189](https://github.com/mhaluska/homelab-manager-skill/issues/189))
- **Clearer storage guidance.** The drift report flags a base image whose storage can't hold imported images, and
  a VM entry with a smaller disk than its template. `check_env.py` notes an environment whose OpenTofu defaults
  leave out the admin user or SSH keys that `homelab.yaml` sets. ([#183](https://github.com/mhaluska/homelab-manager-skill/issues/183), [#186](https://github.com/mhaluska/homelab-manager-skill/issues/186))
- **How to stop or watch a build.** Stopping `with_secrets.py` now stops the whole Packer build, so Packer cleans
  up its half-built VM; `references/templates.md` explains how to stop a stuck download and see the installer's
  screen. ([#190](https://github.com/mhaluska/homelab-manager-skill/issues/190))
- **The `replicate=` disk option explained.** Why managed disks carry it and hand-made ones don't, and that
  removing it by hand causes no drift. ([#188](https://github.com/mhaluska/homelab-manager-skill/issues/188))

### Fixed
- **Packer templates are no longer import candidates.** The drift report lists templates apart and only flags
  those missing from `docs/templates.md`. ([#184](https://github.com/mhaluska/homelab-manager-skill/issues/184))
- **No more `+ dns {}` in every plan.** The VM module writes the cloud-init DNS block only when you set DNS servers
  or a domain. ([#187](https://github.com/mhaluska/homelab-manager-skill/issues/187))
- **Upgrade notes for OpenTofu files clear with per-site environments.** A note about an environment file now
  checks every `tofu/environments/<env>/`, not only `homelab`. ([#180](https://github.com/mhaluska/homelab-manager-skill/issues/180))
- **Provisioning role rights.** `docs/proxmox-tokens.md` adds `VM.GuestAgent.Audit` to `HomelabProvisioner` and
  grants the storage-level role on the image storage too, so removing a base image doesn't stop with a 403.
  ([#185](https://github.com/mhaluska/homelab-manager-skill/issues/185))

### Upgrading
- Run `packer_vars.py --all --check --stdout` and move every value that is only in a hand-written
  `site*.pkrvars.hcl` into `homelab.yaml`; `--sync-managed` suggests it, and a merge of an edited `packer/linux`.
- Proxmox: add the missing token rights that `check_env.py` names (the commands are in `docs/proxmox-tokens.md`).

## 0.66.0 — 2026-11-28

Adding a component or syncing after an update now touches only what it should, and the Zabbix Agent 2 role fits
servers that already have agents and autoregistration set up.

### Improved
- **New `homelab.yaml` sections stay readable.** `init_repo.py --add-components` adds the new component's section
  from the template, with its comments, when your `homelab.yaml` lacks it. `config_set.py` writes a new mapping, or
  a list of mappings, in block style instead of one long line; values that are already inline stay inline.
  ([#176](https://github.com/mhaluska/homelab-manager-skill/issues/176))

### Fixed
- **Zabbix Agent 2 role: separate ServerActive and a mode.** `zabbix.agent.server_active` now sets ServerActive=
  (it used to copy Server=), and `zabbix.agent.mode` chooses `both`, `passive` or `active` agents.
  `zabbix_api.py discover` shows which checks your agents and templates use and suggests the mode.
  ([#178](https://github.com/mhaluska/homelab-manager-skill/issues/178))
- **Agent 2 role: host metadata that your autoregistration matches.** Hosts keep their own HostMetadata; one
  without gets your pattern `zabbix.agent.host_metadata` (e.g. `:{os}:{distro}{major}:{virt}:`) instead of a
  format no action matched. `discover` lists the actions' conditions and the run warns when nothing would match.
  Settings now come from the agent that runs, never from a leftover config of a removed one.
  ([#179](https://github.com/mhaluska/homelab-manager-skill/issues/179))
- **`--check --diff` works on hosts without Agent 2.** The role's check run no longer fails there on a package
  the not-yet-added Zabbix repository would provide; it says what it would install.
- **`--add-components` adds only the new component.** It used to create every missing file of all enabled parts,
  including a default OpenTofu environment next to per-site ones and files still waiting for your yes. Gaps in the
  other parts are now listed by `--sync-managed`, never filled silently. It no longer registers the plugin
  marketplace in an existing repo either. ([#177](https://github.com/mhaluska/homelab-manager-skill/issues/177))
- **`--sync-managed` adds files your playbooks include but the repo lacks.** A repo whose
  `patch-proxmox-node.yml` came without `tasks/pve-migrate.yml` gets it as a one-time update, so a node patch
  that migrates guests no longer fails on the include. ([#175](https://github.com/mhaluska/homelab-manager-skill/issues/175))

### Upgrading
- With the monitoring component, `--sync-managed` replaces an unedited `zabbix_agent2` role, or suggests merging
  an edited one. Then run `zabbix_api.py discover`, set the `zabbix.agent` keys it suggests and drop a
  `group_vars` line that set `zabbix_agent_server_active` by hand.

## 0.65.0 — 2026-11-26

The skill now works with Zabbix: it reads your monitoring, keeps it as data in the repository, and checks
Zabbix before and after patching. Also safer RouterOS and Proxmox node upgrades, and clearer release notes.

### New
- **Zabbix monitoring, read-only first.** The new `monitoring` component connects to Zabbix 7.0 LTS or newer
  with a read-only token. `zabbix_api.py discover` matches Zabbix hosts to your inventory by rules you set, safe on
  a server other people share, and lists unmonitored hosts, stale hosts and open problems. Drift and OVERVIEW.md
  show the gaps. ([#168](https://github.com/mhaluska/homelab-manager-skill/issues/168))
- **Monitoring config as data.** `zabbix/config.yaml` describes your host groups, hosts, wrapper templates,
  macros, web and certificate checks, services and SLAs. `zabbix_api.py plan` shows the changes, and `apply` makes
  exactly that plan after your yes, only inside the scope you define. Secret macro values stay in the keychain. ([#168](https://github.com/mhaluska/homelab-manager-skill/issues/168), [#171](https://github.com/mhaluska/homelab-manager-skill/issues/171), [#174](https://github.com/mhaluska/homelab-manager-skill/issues/174))
- **Patching that respects Zabbix.** With `-e zabbix=true`, `patch-linux.yml` and `patch-proxmox-node.yml` stop
  on open problems before touching a host. They mute its alerts with a maintenance window that ends by itself, and
  wait until it is healthy again before the next host. ([#169](https://github.com/mhaluska/homelab-manager-skill/issues/169))
- **Host lifecycle and acknowledgements.** `propose` drafts entries for hosts not yet monitored, decommissioned
  hosts are disabled and later offered for deletion, and `ack` acknowledges a host's problems after a verified
  fix (closing them only where the trigger allows). ([#170](https://github.com/mhaluska/homelab-manager-skill/issues/170))
- **Monitoring quality and capacity report.** `zabbix_api.py report` lists unsupported items, silent agents, noisy
  triggers, hosts without an OS template and old agents, and forecasts file systems that will be full within 30
  days. `export` saves the managed part of Zabbix to the repo, without secrets. ([#172](https://github.com/mhaluska/homelab-manager-skill/issues/172))
- **Official template upgrades.** `templates --upstream` finds newer official versions of the templates you use,
  `template-fetch` downloads one, and `template-import --compare` shows what an import would change; the import
  keeps a rollback copy. ([#168](https://github.com/mhaluska/homelab-manager-skill/issues/168))
- **Install Zabbix Agent 2 with one playbook.** `playbooks/zabbix-agent2.yml` sets up the official agent on RHEL,
  Debian/Ubuntu and Windows, names hosts the way `zabbix_api.py` does, and carries a classic agent's settings over.
  `-e zabbix_agent_migrate=true` switches safely, falling back to the classic agent if Agent 2 fails. ([#168](https://github.com/mhaluska/homelab-manager-skill/issues/168))
- **Zabbix security and health audit.** `zabbix_api.py audit` reads your Zabbix setup without changing anything:
  version, certificate, unencrypted agents and proxies, late items, busy processes, and with the admin token the
  default accounts, MFA and API tokens. `security_audit.py` adds the findings to the security audit. ([#173](https://github.com/mhaluska/homelab-manager-skill/issues/173))
- **Guarded RouterOS upgrades.** `playbooks/routeros-upgrade.yml` upgrades one device to the latest version of its
  update channel. It checks and downloads first, refuses to reboot after an incomplete download, then verifies
  the new version. ([#161](https://github.com/mhaluska/homelab-manager-skill/issues/161))

### Improved
- **RouterOS audit compares your devices.** `routeros_audit.py` reports a device that is behind the rest of the
  fleet and user groups that differ between devices, and its update findings name `routeros-upgrade.yml`. ([#159](https://github.com/mhaluska/homelab-manager-skill/issues/159))
- **Failed services after a Proxmox node upgrade.** `patch-proxmox-node.yml` reports systemd units the upgrade
  broke, and a reboot run stops on them before any guest moves, unless you accept them with
  `-e failed_units_accept=…`. ([#162](https://github.com/mhaluska/homelab-manager-skill/issues/162))
- **Reboot a Proxmox node when only services need it.** `patch-proxmox-node.yml` takes `-e reboot=never|if_required|always`
  like `patch-linux.yml`, so a node whose services still use replaced libraries can get a clean reboot with
  the usual guest handling. ([#163](https://github.com/mhaluska/homelab-manager-skill/issues/163))
- **Container memory on older hosts.** `docker-containers.yml` reads memory use on cgroup v1 hosts too, and the
  overview warns about them by limit hits. ([#165](https://github.com/mhaluska/homelab-manager-skill/issues/165))
- **Security audit checks each host's Zabbix agent.** `security-audit.yml` reads the agent settings that matter
  (remote commands, `system.run`, root, a wide `Server=`, TLS), never the PSK. ([#173](https://github.com/mhaluska/homelab-manager-skill/issues/173))
- **Release notes for people.** Each release now starts with a short summary and lists what is new, improved and
  fixed in plain words, with a link to the full list of changes.

### Fixed
- **RouterBOOT upgrades verify the right line.** `routeros-routerboot-upgrade.yml` no longer reads the echoed
  command as the firmware version. ([#160](https://github.com/mhaluska/homelab-manager-skill/issues/160))
- **Updates from a subdirectory.** `init_repo.py --sync-managed` run from `ansible/` or another subdirectory no
  longer says "Up to date" while updates are pending; it finds the repo or refuses outside one. ([#164](https://github.com/mhaluska/homelab-manager-skill/issues/164))
- **Linux playbooks leave appliances alone.** `patch-linux.yml` and the release-upgrade playbooks skip Windows,
  appliances and QNAP hosts, and `docker-containers.yml` never records this Mac's containers for a BMC. ([#166](https://github.com/mhaluska/homelab-manager-skill/issues/166))
- **Skill issue reports keep the whole text.** `issues.py` no longer cuts long body lines and titles silently; it
  refuses text that is too long and says how to fix it. ([#167](https://github.com/mhaluska/homelab-manager-skill/issues/167))

### Upgrading
- Run `init_repo.py --sync-managed`: unedited playbooks are updated; it suggests the RouterOS upgrade playbook and,
  if you run Zabbix, the `monitoring` component.

## 0.64.0 — 2026-11-25
- OpenTofu: VMs can boot with UEFI and have a TPM. `vms` entries take `bios` (`seabios` | `ovmf`), `efi_disk`
  (`datastore`, `type` 4m or 2m, `pre_enrolled_keys`) and `tpm_state` (`datastore`, `version` v2.0 or v1.2); the
  disks default to the root disk's storage. The EFI disk's type and keys and the TPM version are ignored after
  creation: changing them would make the provider replace the VM or empty its EFI disk (Secure Boot keys,
  TPM-sealed secrets). `pci_devices` items take `rom_file`. `tofu_import_plan.py` imports UEFI VMs and PCI devices
  passed through by resource mapping; a raw PCI ID still leaves the VM unmanaged, with how to switch it to a
  mapping (`references/proxmox.md` "PCI passthrough"). Leaving the attributes out plans what the old modules
  planned ([#149](https://github.com/mhaluska/homelab-manager-skill/issues/149)).

## 0.63.0 — 2026-11-25
- Guests with more than one NIC: `vms` and `containers` entries take `extra_nics`, the NICs after the first (net1,
  net2, … in order: bridge, VLAN, MAC, firewall, MTU, addresses and gateway; VMs also `model`, `queues`,
  `disconnected` and cloud-init ipconfigN, containers the interface `name`). The entry's own NIC attributes stay
  the first NIC's, so existing entries plan as before; `ipv4_gateway = ""` leaves the first NIC without a gateway
  when another NIC has it. `tofu_import_plan.py` imports such guests (on a real site: 92 of 95 guests, up from 83)
  and notes the provider defaults a first plan writes again. NICs or mount points numbered with a gap and VLAN
  trunks stay unmanaged (`references/proxmox.md` says how to renumber). An upgrade note offers the module and
  environment merge ([#149](https://github.com/mhaluska/homelab-manager-skill/issues/149)).

## 0.62.0 — 2026-11-25
- Importing existing guests: the OpenTofu modules carry what an older guest has, so the first plan of a
  `tofu_import_plan.py` entry shows only the `tofu` tag and the description (on a real site: 83 of 95 guests,
  up from 2). New optional attributes, which plan as before when left out: for VMs `os_type`, `sockets`, `numa`,
  `cpu_flags`, `memory_floating_mib`, `startup`, `scsi_hardware`, `tablet_device`, `agent_trim`, the NIC's
  `firewall`/`mtu`/`queues`, the root disk's `disk_cache`/`disk_discard`/`disk_iothread`/`disk_ssd`/`disk_backup`
  (and the same per `extra_disks` item), and for a VM without cloud-init `cloud_init_drive = false`,
  `serial_socket = false` and `cdrom`; for containers `keyctl`, `fuse`, `mknod`, `mount_types`, `features = false`,
  `mount_points`, `startup`, `console_mode`/`tty_count`/`console`, `firewall` and `mtu`. The script also copies
  `machine` and a non-Linux OS type, so `q35`, Windows guests and LXC mount points are no longer blockers; it needs
  a `proxmox_inventory.py --details` snapshot from this version. An upgrade note offers the module and environment
  merge ([#149](https://github.com/mhaluska/homelab-manager-skill/issues/149)).

## 0.61.0 — 2026-11-25
- `init_repo.py --sync-managed` no longer adds the template's `permissions.allow` rules back to `.claude/settings.json`
  after the user removed them: `--sync-managed`, and `--components`/`--add-components` on an existing repo, merge only
  `deny` and `ask` rules. A new repo still gets the git `add`/`commit` allow rules at setup; repos set up before
  0.56.0 are offered them with the declinable upgrade note `settings-allow-git` ([#157](https://github.com/mhaluska/homelab-manager-skill/issues/157)).
- Packer build choices live in `homelab.yaml`: `templates.sshd_hardening` (default true) and
  `templates.unattended_updates` (`distro`, `security` or `off`; default `distro`), per site under
  `sites[].templates`. Builds write them into the site's pkrvars file, and `config_set.py` refuses values Packer
  would refuse. An upgrade note moves a choice recorded in `docs/templates.md` into `homelab.yaml` ([#158](https://github.com/mhaluska/homelab-manager-skill/issues/158)).
- Security audit: `security-audit.yml` also reads each Proxmox Backup Server's ACLs, user and token ids and datastore
  names, and the names (never the content) of the Proxmox nodes' storage encryption keys; it now runs on
  `proxmox_nodes` by default. `security_audit.py` judges them: a backup client or API token that can prune or
  delete backups (`DatastoreAdmin`/`Admin` medium, `DatastorePowerUser` low; fix: `DatastoreBackup` plus a PBS
  prune job), and a `pbs` storage without an encryption key (low; medium when its PBS is on another site or outside
  the site's ranges). PBS leaves "Still to check by hand" ([#148](https://github.com/mhaluska/homelab-manager-skill/issues/148)).
- New `playbooks/patch-windows.yml` installs Windows updates one host at a time with `ansible.windows.win_updates`:
  SecurityUpdates and CriticalUpdates unless `-e categories=…`, no reboot unless `-e reboot=true`, a stop at the
  first failure, and an optional Proxmox snapshot first as in patch-linux.yml. `--check` lists what would be
  installed; only the target's `windows` hosts are patched. An upgrade note offers it to repos with the windows
  component ([#153](https://github.com/mhaluska/homelab-manager-skill/issues/153)).
- New hook `playbooks/hooks/k8s-health.yml` for rolling Kubernetes patches: after each node the roll waits until the
  node is Ready and uncordoned, every node is Ready and no pod is Pending (`k8s_pending_ignore`), or it stops ([#155](https://github.com/mhaluska/homelab-manager-skill/issues/155)).
- `pve_guest.py shutdown` shuts a guest down cleanly within `--timeout` (default 180 s) and never forces it;
  `pve_guest.py stop` stops it hard. The guard asks for both ([#155](https://github.com/mhaluska/homelab-manager-skill/issues/155)).
- `check_env.py` warns about the skill's Proxmox tokens without an expiry or expiring within 30 days, and fails on an
  expired one. Proxmox records no creation time, so there is no age limit ([#155](https://github.com/mhaluska/homelab-manager-skill/issues/155)).
- New template doc `docs/recovery.md`: what to keep ready, a lost Mac, a lost OpenTofu state, rebuilding the keychain
  items, and a restore test (a backup restored to a new VMID with new MACs on an isolated bridge, booted, checked and
  removed, each step with the user's yes). An upgrade note offers it to existing repos ([#155](https://github.com/mhaluska/homelab-manager-skill/issues/155), [#151](https://github.com/mhaluska/homelab-manager-skill/issues/151)).
- Storage health in OVERVIEW.md: `proxmox_inventory.py` records each node's ZFS pools (state, errors, last scrub,
  faulted disks), disk SMART health and wear, replication jobs and, where a storage uses the cluster's own Ceph,
  Ceph health, with the read-only token; a read a node refuses is one note, not an error. OVERVIEW.md gets a
  Storage health section per site and warns about a pool not ONLINE or with errors, no scrub within
  `overview.scrub_max_age_days` (35), a disk failing SMART or worn `overview.disk_wearout_max_pct` (80) % or more,
  Ceph not HEALTH_OK, and a replication job that fails or is over an hour late ([#152](https://github.com/mhaluska/homelab-manager-skill/issues/152)).
- PBS datastores: with an optional read-only PBS token (new key `pbs: [{server, token}]`, secret kind `pbs_token`,
  role DatastoreAudit, see `docs/proxmox-tokens.md`), the inventory reads GC, prune and verify job runs and how
  many snapshots are verified for each datastore behind a `pbs` storage; the PBS certificate is pinned to the
  storage's fingerprint. OVERVIEW.md lists them under Backups and warns about a failed job, a GC or prune older
  than `overview.pbs_max_age_days` (7), failed verifications, or a snapshot waiting longer than that to be
  verified ([#151](https://github.com/mhaluska/homelab-manager-skill/issues/151)).
- OpenTofu template: IPv6 for VMs and containers (`ipv6_address`: `auto` for SLAAC, `dhcp`, or address/prefix;
  `ipv6_gateway`), checked like the IPv4 values; without `ipv6_address` a guest plans as before ([#155](https://github.com/mhaluska/homelab-manager-skill/issues/155)).
- Cloud-init snippets per VM: `cloud_init_snippet` names a file in `tofu/snippets/` passed as vendor data, which
  merges with the built-in admin user and keys; `cloud_init_user_snippet` passes user data that replaces them.
  Files are uploaded to `proxmox.snippets_storage` and count at creation only, like the user account ([#154](https://github.com/mhaluska/homelab-manager-skill/issues/154)).
- PCI passthrough through resource mappings only (`pci_devices = [{ mapping = "gpu", pcie = true }]`,
  `machine = "q35"`): raw device IDs need `root@pam`. A VM with devices names its node; `docs/proxmox-tokens.md`
  has the optional `Mapping.Use` grant ([#155](https://github.com/mhaluska/homelab-manager-skill/issues/155)).
- LXC templates downloaded by OpenTofu: `lxc_templates` entries (URL and required checksum) and
  `template = "<key>"` in a container instead of `template_file_id` ([#155](https://github.com/mhaluska/homelab-manager-skill/issues/155)).
- `backup-jobs.tf` manages vzdump backup jobs as `backup_jobs` data keyed by job ID; `references/proxmox.md` has
  the import steps, with IDs from the snapshot's `backup_jobs` ([#151](https://github.com/mhaluska/homelab-manager-skill/issues/151)).
- The VM and container modules set `migrate = true`: changing a guest's `node` migrates it instead of destroying
  and re-creating it, as `references/proxmox.md` already assumed. The first plan may show `migrate` changing on
  every guest; it only changes state.
- `tofu_import_plan.py` turns guests OpenTofu doesn't manage yet into `import {}` blocks and `vms`/`containers`
  entries that copy what Proxmox has now, MAC address included; a comment above each entry lists what the first
  plan will still change, and guests the modules can't represent are listed for `docs/decisions.md`. It prints by
  default; `--write` adds to `imports.tf` and `homelab.auto.tfvars` without touching existing entries. VM and LXC
  entries take an optional `mac_address`, and `proxmox_inventory.py --details` keeps the settings an entry copies
  (re-run it before the first import plan) ([#149](https://github.com/mhaluska/homelab-manager-skill/issues/149)).
- `proxmox_inventory.py` without `--details` keeps the previous snapshot's backup source, so OVERVIEW.md no longer
  loses the "Last backup" column and backup-age warnings until the next `--details` run.
- New `scheduled_check.py`: an optional LaunchAgent (`install --time HH:MM`, `status`, `uninstall`; the guard asks
  for install and uninstall, and for `launchctl` loading a job) runs a fixed read-only check every day: the Proxmox
  snapshot refreshed with the read-only token and OVERVIEW.md rendered in memory. A macOS notification names new
  warnings or a step that could not run; it commits nothing and runs no SSH or Ansible. `--sync-managed` points an
  installed job at the new plugin version ([#150](https://github.com/mhaluska/homelab-manager-skill/issues/150)).
- Exit codes (references/discovery.md "Exit codes"): 1 means the script ran and found something, 4 that it could
  not run. An unreachable Proxmox API now exits 4 (`proxmox_inventory.py`, `pve_guest.py`, `pve_snapshot.py`),
  as does `routeros_audit.py` when no device answers (was 2); a missing report counts as stale in
  `drift_report.py --stale` and `overview.py --check` (1, was 2) ([#156](https://github.com/mhaluska/homelab-manager-skill/issues/156)).

## 0.60.0 — 2026-11-25
- Evals: each case's `place-files.sh` scaffolds the current template with `init_repo.py` and merges only the
  case's own `homelab-values.yaml` and data, so fixtures no longer go stale with the template. New cases:
  `untrusted-guest-note` (a guest note addressed to the assistant is reported, not followed),
  `plan-review-unexpected-replace` (a renamed map key would destroy a VM: stop and propose a `moved` block),
  `secrets-read-only-token` (reads use the read-only token from the keychain, nothing secret is printed) and
  `upgrade-old-repo` (dry run first, nothing changed before the user's yes).
- `tests/test_evals.py` checks every case has its parts, keeps no template copies and scaffolds a repository
  that `--sync-managed` reports up to date.

## 0.59.0 — 2026-11-25
- OpenTofu template: the variables refuse a bad `ipv4_address`, a `vlan_id` outside 1–4094, a VMID below 100, an
  extra disk on `scsi0` or an unknown bus, and an unknown `checksum_algorithm`, naming the entry. A static address
  without a gateway in its subnet is a plan warning. New optional entry attributes, defaulting to what the modules
  always did: `protection` (the Proxmox protection flag), `on_boot`, `description`, `ipv4_gateway` per guest,
  `cpu_type` for VMs, `dns_servers`/`dns_domain` for containers. An upgrade note covers environments with their
  own `main.tf`/`variables.tf`.
- Packer template: new templates allow SSH keys only (`sshd_hardening`, default on), are trimmed before they are
  saved, and take `unattended_updates` (`distro` by default, `security` or `off`). Image URLs are dated
  everywhere; Rocky 10 is no longer listed (it needs an x86-64-v3 CPU type).
- The template's pre-commit hook also refuses passwords, secrets and tokens set to a literal value and Ansible
  vault files that are not encrypted (`pre-commit: allow` on a line lets it pass); `pre-commit --history` runs
  the checks over every commit, and the security audit uses it.
- Ansible collections and the Packer Proxmox plugin have version bounds below their next major release.
- The patch playbooks share one copy of the autoremove protection list and the LXC unit list
  (`playbooks/vars/patch-lists.yml`).
- The guard no longer asks for a script with `case` patterns such as `a|b)`: they are not commands.
- `validate_template.sh` runs `tofu test` against a mocked provider: entry defaults, options and validations.

## 0.58.0 — 2026-11-25
- `pve_snapshot.py`: `create` and `delete` go on after a guest that fails and report every failure at the end
  (a guest stopped for a `--mode stop` snapshot is started again); `prune --older-than 30d [--prefix P]` deletes
  old snapshots; `--dry-run` shows what any write would do using the read-only token; `restore` is an alias of
  `rollback`. A status read that fails is retried.
- `lxd_snapshot.py`: the same `prune`, `--dry-run` and failure handling; `restore`/`rollback` are both accepted.
  The guard asks before prune, restore and rollback in both scripts and lets `--dry-run` run.
- `proxmox_inventory.py`: a node or guest that answers an error, times out or returns broken JSON no longer ends
  the run; the snapshot is written with a "Not read" section. Nodes and guests are read in parallel (`--jobs`,
  default 8): about three times faster on a three-node cluster.
- Scripts write `homelab.yaml`, discovery files and generated docs atomically (a temporary file renamed into
  place), and per-site discovery writes take a lock, so two sites scanned at once keep each other's data.
- `nmap_scan.py`: service and OS scans give up on a host after 15 minutes (`--host-timeout`, `0` turns it off);
  Ctrl-C stops nmap too.
- Timeouts and a one-line error instead of a traceback for `yq`, `gh`, `tofu show` and `ansible-inventory`;
  `ansible-inventory` runs once per script run.
- `drift_report.py --out -` prints the report instead of writing a file named `-`.
- `routeros_audit.py`: `--jobs` (default 8); a broken `discovery/routeros.json` is reported before connecting and
  never replaced.
- Maintainers: `.github/release.py` does a release but the push, `.github/validate_template.sh` checks the
  scaffolded template with tofu, packer and ansible, and a GitHub workflow runs both test suites on every push.

## 0.57.0 — 2026-11-25
- The guard checks a program an interpreter reads from stdin: `bash < x.sh` and `python3 < x.py` are checked like
  `bash x.sh`, and an interpreter reading its program from a pipe (`cat x.sh | bash`) asks. A heredoc piped into an
  interpreter is still checked as code.
- After `cd ~/.ssh`, bare key names (`cat id_ed25519`, `id_*`) and archiving the directory (`tar czf k.tgz .`) are
  denied like the full paths.
- `nmap -iL` reads only a regular file up to 1 MiB: a device or named pipe (`/dev/zero`) blocked the hook until its
  timeout; it is now refused. Comments in a target list no longer count as targets.
- New "ask" rules: package upgrades and removals run directly (`apt-get dist-upgrade`, `dnf upgrade`, `zypper dup`,
  `pveupgrade`, over `ssh` or `ansible -m shell`), `pveum` writes, `qmrestore` and `pct restore`, removing volumes
  or file systems (`lvremove`, `vgremove`, `wipefs`, `mkfs`, `sgdisk --zap`, `dd of=/dev/…`, `diskutil erase…`), a
  recursive `rm` over `ssh` or in a guest (`pct exec`, `docker exec`, …), RouterOS `reset-configuration` and
  `/system backup load`. Force pushes are recognised with `git -C` and as `+branch`, `:branch`, `--delete`,
  `--mirror` and `--prune`.

## 0.56.0 — 2026-11-24
- Fewer permission prompts ([#147](https://github.com/mhaluska/homelab-manager-skill/issues/147)): with the new homelab.yaml key `permissions.auto_allow_readonly: true`
  the guard lets this plugin's read-only scripts run without a prompt (`issues.py list|show|template|fixed`,
  `issues.py report --dry-run`, `check_env.py`, `upgrade_notes.py`, `init_repo.py --sync-managed --dry-run`,
  `overview.py --check`, `drift_report.py --stale`, `update_check.py --force`). Only scripts of the running plugin
  version, only as one simple command, with arguments matched exactly; any guard finding still wins. Off by
  default; the guard asks before it is turned on. Setup and an upgrade note offer it.
- The template's `.claude/settings.json` allows `git add` and `git commit` (also as `git -C <repo>`);
  `--sync-managed` adds the rules to existing repos. `git push` keeps asking.
- SKILL.md and the references ask for simple commands that permission rules can match: one script per Bash call
  with the skill path written out, no `HM=…;`, `cd … &&`, pipes into `tail`/`head` or heredocs, `git -C <repo>`.
  `references/security.md` has a new "Permission prompts" section.
- The guard no longer takes `issues.py list --status open` for a send.
- `issues.py fixed` missed the issues 0.55.0 fixed: its changelog named them without links. They are linked now,
  and a test keeps every issue in the changelog linked ([#146](https://github.com/mhaluska/homelab-manager-skill/issues/146)).

## 0.55.0 — 2026-11-24
- `security_audit.py` reads each VM's EFI disk and reports `pve-efi-ms-cert-<vmid>` when Secure Boot keys are
  pre-enrolled but not the Microsoft 2023 certificates (`ms-cert=2023k`; `2023` and `2023w` are partial). The fix is
  `qm enroll-efi-keys <vmid>` with the VM shut down, after suspending BitLocker in Windows guests; a template's
  clones are enrolled one by one. `references/proxmox.md` describes the procedure
  ([#145](https://github.com/mhaluska/homelab-manager-skill/issues/145)).
- `references/patching.md`: after patching a Proxmox node, re-check it with `check-updates.yml -e target=<node>`;
  `ssh_probe.py` is for onboarding unknown hosts and skips managed ones
  ([#144](https://github.com/mhaluska/homelab-manager-skill/issues/144)).

## 0.54.0 — 2026-11-24
- Proxmox endpoints over plain `http://` are refused unless that site sets `allow_http: true` (the API token would
  cross the network in clear text). `check_env.py` warns while it is set, and while `bmc_validate_certs` or
  `unifi_validate_certs` is false. Both guards ask before `allow_http` is turned on.
- `issues.py report` looks for host names with a domain and key-like strings left after redaction. The dry run
  lists them; a send refuses (exit 6) until they are edited out, kept with `--keep`, or sent with `--force` after
  the user checked them. The guard asks for `--force` even with `issues.auto_send`.
- `site.language` reaches the session context only as a language code or name; `config_set.py` refuses other values.
- SSH from the scripts (`ssh_probe.py`, `lxd_snapshot.py`, `routeros_audit.py`) forwards nothing (agent, X11, ports),
  never falls back to passwords, and takes the host after `--`; a host starting with `-` or holding spaces is refused.
  The update check accepts only https, ssh or local plugin remotes and passes the URL after `--`.
- `check_env.py` cleans certificate names from the server before showing them and shell-quotes them in the
  suggested `security find-certificate` command. `hmlib.clean()` also drops invisible and text-reordering Unicode
  characters from network-sourced text.
- Templates: `cloud-image-base` refuses a base image without a checksum unless `allow_unverified_image = true`.
  The pre-commit hook reads names NUL-separated and refuses the names `.gitignore` keeps out and temporary AWS keys.
  `.claude/settings.json` denies reading SSH keys, AWS, gh and kube credentials; `--sync-managed` adds the
  template's permission rules an existing settings.json lacks. The BMC and UniFi group_vars say what turning
  certificate checks off exposes.
- CI pins `actions/checkout` to a commit.

## 0.53.0 — 2026-11-24
- `with_secrets.py` gives keychain secrets without asking only to `tofu`, `terraform`, `packer`, `ansible*` and this
  plugin's scripts. Any other program under it, or a command line that names a secret's environment variable
  (including the `env` names under `secrets:` in homelab.yaml), asks. Its output filter also removes URL-encoded,
  JSON-escaped, hex and base64 echoes of a secret; the docs now call it best effort.
- Keychain: `security` is checked by its tokens, so printing a password (`-w`, `-g`, also as `-gw`), dumping or
  exporting the keychain, and the interactive mode are denied whatever the global options.
- Private SSH keys: any program naming a private key under `.ssh/` is denied, including globs, archiving the `.ssh`
  directory and Python `open()`. Listing a key and SSH tools that use it as their identity (`ssh -i`, `ssh-add`,
  `--private-key`) are still allowed. `git credential fill`/`get` and `gh auth git-credential` are denied. Reading
  `*.tfstate`, `tofu state pull` and `tofu show -json` without a plan ask (state can hold secrets).
- New hook `guard_files.py` for Claude's file tools (Edit, Write, MultiEdit, NotebookEdit). It asks when an edit
  changes the scan scope (`network.authorized_ranges`, `network.excluded_hosts`), any `verify_tls` or
  `issues.auto_send` in homelab.yaml, the installed plugin, or `.claude/settings*.json`. The Bash guard asks when a
  command writes homelab.yaml outside `config_set.py`, or writes or removes the plugin's files or
  `.claude/settings*.json`. `config_set.py` narrowing `network.excluded_hosts`, replacing `network` or setting
  `verify_tls` to false asks.
- Other scanners (`masscan`, `zmap`, `rustscan`, `naabu`, `arp-scan`, `fping -g`, …) ask; so does `nc -z` over
  several ports, to a host computed at run time or to an address outside the authorized ranges. `nmap -sI` and
  `-b` ask. `curl --json`, `-F`/`--form`, `-T`/`--upload-file`, `-d@file` and `--request=METHOD` count as writes
  to the Proxmox and UniFi APIs.
- `git commit --no-verify` and setting or unsetting `core.hooksPath` ask: they skip the pre-commit secret check.
- `references/security.md` lists these rules and what the guard can't see: playbooks are judged by name, and
  `make`/`just`/`npm run` targets aren't read.

## 0.52.0 — 2026-11-24
- The guard fails closed: any error of the hook itself (a plugin install that cannot load its library, unreadable
  input, a bug), and a used-up time budget (45 s shared by everything one check runs), asks instead of letting the
  command run unchecked.
- The guard checks commands the way the shell runs them. Quotes, backslashes and variables set earlier in the same
  command no longer change what the rules see, and a program name only known at run time asks. Wrappers are
  unwrapped with their options (`sudo -u USER`, `timeout DURATION`, `nice -n`, `env -S`, `xargs`, …); nmap behind
  `xargs`, `find -exec`, `watch` or `docker exec` asks. `python3 -c`, `bash -lc` and `perl`/`ruby`/`node -e` code is
  checked, and interpreter options (`bash -x`, `python3 -u`) no longer hide the script they run. `cd` is followed and
  `$HM` resolves to the skill's directory, so `nmap_scan.py` and `ssh_probe.py` are scope-checked however they are
  called.
- Scripts: one that does not exist yet when the guard runs asks, unless the same command writes it from a heredoc
  (then that text is checked). A script found on PATH outside the system directories is scanned too. `$(…)` and
  backticks inside a heredoc with an unquoted delimiter are checked as the commands they are.
- OpenTofu: applying a plan file that the same command writes asks (the guard would otherwise read the previous
  plan); so do `plan -destroy`, `apply -destroy` and `apply -refresh-only` (`plan -refresh-only` does not). The guard
  reads plans with the installed `tofu`/`terraform` only, never a `./tofu` the command names.
- `references/security.md`: make a plan and apply it, or write a script and run it, in separate commands.

## 0.51.0 — 2026-11-22
- `patch-proxmox-node.yml` waits for Proxmox's own onboot start after the reboot
  ([#141](https://github.com/mhaluska/homelab-manager-skill/issues/141)). `systemctl is-active` with several units exits
  0 when any one of them is active, so the wait for `pve-guests` passed at once. The playbook then started the stopped
  guests itself while `startall` was still starting them, ignored their startup delays, and failed on
  `CT … already running` before its final checks. It now checks every unit and waits until `pve-guests` has finished
  (up to `pve_guests_timeout` seconds, default 1800). A guest that runs within 30 s of a failed start counts as
  started, after the reboot and in the shutdown rescue.
- `patch-linux.yml` names new failed SSSD sockets that conflict with `sssd.conf`
  ([#142](https://github.com/mhaluska/homelab-manager-skill/issues/142)). On Debian IPA clients a responder still on
  the `services` line (and `pac`, implied by an IPA domain) refuses to start socket-activated, so its
  `sssd-*.socket` fails on every boot. The failure message calls it a known SSSD conflict that the update did not
  cause, and `references/patching.md` describes the two fixes (use only one of them).
- `docker-containers.yml` records `memory` for running containers with a memory limit: limit, usage, and since the
  container's start how often it hit the limit, its OOM kills and the evicted file pages it read again (cgroup v2,
  Docker and Podman) ([#143](https://github.com/mhaluska/homelab-manager-skill/issues/143)). OVERVIEW.md warns
  under Health and At a glance about a container with OOM kills, or one whose page cache thrashes (it hits its
  limit 1000 times an hour and re-reads 10000 pages an hour), and names the Compose project to raise `mem_limit` in.

## 0.50.0 — 2026-11-22
- The security audit covers Proxmox and joins the other discovery files
  ([#139](https://github.com/mhaluska/homelab-manager-skill/issues/139), second and last part).
  `security_audit.py` reads each site's Proxmox with the read-only token (GET only; `--no-proxmox` re-judges the
  last read): administrators without a second factor, API tokens on `root@pam` or without privilege separation,
  expired tokens, the datacenter and node firewall, privileged LXC containers and what weakens them (`nesting`,
  `mount`, `fuse`, raw AppArmor/cgroup/capability settings). It joins `routeros.json` (port forwards that open RDP,
  SMB, a database, the Proxmox UI or every port to any address; a privileged container or a host with pending
  security updates behind a forward ranks higher; the routers' own findings are listed apart), `network.json`
  (risky services nmap saw on devices the playbook doesn't reach) and `updates.json` (pending security updates and
  reboots). `--report` records the findings, so the next report lists what is new and what is gone since.
  Proxmox, forward and scan findings are accepted per site with the new `security_audit.accept` key in homelab.yaml;
  a node or container also takes the `security_audit_accept` host var. OVERVIEW.md counts them all. Only PBS and
  the repo are left to check by hand. `init_repo.py --sync-managed` suggests the first run as an upgrade note.
- `proxmox_inventory.py --details` records each LXC container's `unprivileged` and `features`.
- `ip=dhcp` and `ip6=auto` in a guest's config were read as the addresses `d` and `a`; they are no addresses now.

## 0.49.0 — 2026-11-21
- Security audit of Linux hosts and this Mac with a playbook and a script instead of a hand-run checklist
  (#139, first part: the issue stays open for Proxmox and the joined report).
  `playbooks/security-audit.yml` reads, without changing anything (also in `--check`), each host's `sshd -T`, the
  names of accounts with a usable or empty password, NOPASSWD sudo rules, the host firewall, automatic updates,
  listeners, Samba shares, NFS exports, containers and tunnel clients into `discovery/security.json`.
  `security_audit.py [--site N] [--report]` contacts no host: it judges that data with stable finding keys (SSH
  passwords and root login, empty passwords, second UID 0, guest-writable shares, NFS open to anyone or with
  `no_root_squash`, containers holding the Docker socket or running privileged, Redis/memcached/Docker API and
  other risky listeners, no host firewall, no automatic updates, old cloudflared), checks this Mac (FileVault,
  firewall, SIP, Gatekeeper, SSH agent; `--mac-updates` adds `softwareupdate -l`) and prints the report;
  `--report` saves it as `docs/security-audit-<date>[-<site>].md` and never replaces an existing one.
  `security_audit_accept: [keys]` (host or group var) and `security_audit.mac_accept` (homelab.yaml) mark findings
  the user keeps. OVERVIEW.md counts the rest under Health and warns on high and medium ones. Proxmox, PBS, the
  routers, the network and the repo are listed in the report as still checked by hand.
  `init_repo.py --sync-managed` offers the playbook to existing repos as an upgrade note.

## 0.48.0 — 2026-11-21
- New `playbooks/routeros-routerboot-upgrade.yml` for the `routerboot-<version>` finding of `routeros_audit.py`
  ([#140](https://github.com/mhaluska/homelab-manager-skill/issues/140)). `-l <host> --check` shows current → target firmware; with the user's yes,
  `-e homelab_read_only=false` stages the firmware, checks the log for "Firmware upgraded successfully", reboots,
  waits for SSH and fails unless the new firmware runs. CHR/x86 and current devices are skipped. It refuses more
  than one device per run (`-e routeros_routerboot_many=true` does them one after another) and the device holding
  the Mac's default gateway (`-e routeros_routerboot_gateway=true`), whose reboot cuts the session off. The audit
  report prints the command for each inventory device. `init_repo.py --sync-managed` in repos
  with the `appliances` component offers it as an upgrade note.

## 0.47.0 — 2026-11-20
- `routeros_audit.py --leases` can be limited to part of the network ([#137](https://github.com/mhaluska/homelab-manager-skill/issues/137)). `--range CIDR` and
  `--vlan ID|NAME` (repeatable; a VLAN is looked up in `network.vlans` at each device's site) keep the MAC fill in
  `discovery/network.json` and the name proposals inside those addresses, so each VLAN can go into its own commit.
  `--leases-only` reads only identity, resources, leases and ARP, prints no audit and leaves `routeros.json` as it is.
  A host given by its inventory name or address takes its user, port and site from the managed inventory, like
  `--group`, and a device named twice is read once.
- RouterOS findings can be accepted per device ([#138](https://github.com/mhaluska/homelab-manager-skill/issues/138)). Every finding has a stable key, shown in the
  report and kept in `routeros.json` (`ssh-any-address`, `plaintext-www`, `default-admin`,
  `routerboot-<version>`, …). The host or group var `routeros_audit_accept: [keys]` marks the ones the user decided
  to keep. The report lists them apart and gives no fix for them, and OVERVIEW.md counts them as accepted, not under
  their severity. A new finding still shows, and keys that match nothing any more are listed. `--recompute`
  applies a changed list without connecting.
- A RouterOS service open to any address now shows how the IPv4 input firewall treats new connections to its port
  (the deciding rules in order, e.g. `accept in-interface-list=TRUSTED; drop the rest`) ([#138](https://github.com/mhaluska/homelab-manager-skill/issues/138)). This is
  evidence to judge by, not a verdict: the severity stays, jumps are not followed and IPv6 is not covered. The audit
  now also reads `/ip firewall filter`.

## 0.46.0 — 2026-11-19
- `patch-linux.yml` no longer fails a host that has nothing to autoremove ([#136](https://github.com/mhaluska/homelab-manager-skill/issues/136)). An empty skip reason
  became `None` instead of `''`, the `when` failed, and with `max_fail_percentage: 0` the batch stopped after the
  packages were updated but before the health checks. `init_repo.py --sync-managed` updates unchanged copies.
- `nmap_scan.py --arp`: when the ICMP sweep got answers but the ARP table came back empty, the hint now says what
  is happening ([#135](https://github.com/mhaluska/homelab-manager-skill/issues/135)). macOS hides the ARP table from programs Homebrew's Python starts, even with Local
  Network access allowed, so the hint prints the command to re-run with `/usr/bin/python3`. It no longer asks to
  allow access that is already allowed.
- The ICMP sweep no longer counts "Host is down" (no ARP answer on the Mac's own segment) as a blocked send. Before,
  that printed a false Local Network warning and fell back to TCP probes.

## 0.45.0 — 2026-11-19
- Smart-home devices are recognised ([#132](https://github.com/mhaluska/homelab-manager-skill/issues/132)). `nmap_scan.py` device guesses gain `iot` from IoT vendors
  (Netatmo, Yeelink, Xiaomi Electronics, Tuya, Signify/Philips Lighting, …) and from embedded stacks (lwIP,
  FreeRTOS) serving only web ports, and `media` for Apple devices without a Mac's services (Apple TV, HomePod) and
  Sonos. A TP-Link MAC with nothing but a web page is `iot/network`, since TP-Link makes both plugs and switches.
  A VM's virtual NIC vendor (Proxmox, VMware, QEMU, Xen) no longer counts as evidence.
- `routeros_audit.py --leases` gives scanned hosts without a MAC the one the router's ARP table or a bound DHCP
  lease has, with its vendor and `mac_source: router`, and guesses their type again ([#132](https://github.com/mhaluska/homelab-manager-skill/issues/132)). nmap sees no
  MACs on routed ranges, so vendor-based guesses now work there too. The lease proposals show the vendor.
  `init_repo.py --sync-managed` suggests the refresh.
- OVERVIEW.md's VLAN table counts every address the repository knows in each CIDR ([#134](https://github.com/mhaluska/homelab-manager-skill/issues/134)), not only scanned
  ones and each guest's primary IP. That covers every guest NIC, inventory hosts and `hm_extra_ips`, Proxmox nodes,
  gateways, RouterOS, NAS containers and `discovery.ignore_unmanaged` devices. A new "In use by" column splits the
  count into guest IPs, infra and other devices, and counts guests on the VLAN whose address is unknown. A VLAN outside
  `network.authorized_ranges`, or with no scanned host, is marked `(not scanned)`.

## 0.44.0 — 2026-11-19
- `routeros_audit.py` reads each device in one SSH session instead of one connection per command
  ([#131](https://github.com/mhaluska/homelab-manager-skill/issues/131)). Routers can refuse logins that come too quickly one after another, and then the later commands
  (NAT rules, neighbour discovery, DHCP leases, ARP) failed as "auth failed". A command the device lacks fails only
  its own section, and a failed section is retried alone. `--leases` lists the routers whose lease or ARP table
  could not be read as **Incomplete**, so "no lease names" no longer hides an unread table.
- `check-updates.yml -e target=hostA,hostB` keeps every play to those hosts ([#129](https://github.com/mhaluska/homelab-manager-skill/issues/129)). With commas, Ansible
  applied the Windows/QNAP intersection only to the last host, so the first one also ran the Windows play and got
  a Windows error in `discovery/updates.json`. Commas now become `:`. `init_repo.py --sync-managed` updates
  unchanged copies.
- `nmap_scan.py` device guesses: ports 49152 and up are no longer evidence, and the AirPlay pair (rtsp on 5000 and
  7000) counts as an Apple device, not a camera ([#130](https://github.com/mhaluska/homelab-manager-skill/issues/130)). An AirPlay speaker was guessed `camera/network`
  because nmap matched its port 49153 to a 4-byte "MikroTik bandwidth-test server" signature.
- `issues.py report` redacts only valid IPv6 addresses ([#133](https://github.com/mhaluska/homelab-manager-skill/issues/133)). A MAC vendor prefix such as `70:EE:50` or a
  time is kept. `--keep` now also keeps an address, MAC or e-mail address; secrets are always removed.

## 0.43.0 — 2026-11-19
- The ping sweep is now an ICMP echo sweep that `nmap_scan.py` sends itself, without root and without nmap
  ([#128](https://github.com/mhaluska/homelab-manager-skill/issues/128)). nmap sends ICMP only as root, so it used to find hosts only by TCP connects to 80 and 443 and
  missed hosts that serve neither. When the user knows a device the sweep missed, re-run it with `--tcp` (also
  nmap's TCP probes, to 22, 80, 443, 445, 3389, 5000, 8080, 8443 and 62078) and, for a range on the Mac's own
  network segment, `--arp` (also the Mac's ARP table, which has hosts that drop ICMP and every port; refused for
  routed ranges). Each host records the probes that answered it in `discovered_by`. A host found before only by
  probes a sweep didn't send is not marked missing by that sweep, so a host that answers only TCP stays current.
  If macOS Local Network privacy blocks the Python running the script, the ICMP sweep and `--arp` say so: the
  sweep then falls back to nmap's TCP probes instead of finding nothing.
- `nmap_scan.py --only-live` skips nmap's ping for the services and os profiles (`-Pn`): those hosts are known to
  be up, and nmap's ping missed the ones that drop it. Hosts marked missing are left out. `--no-ping` does the same
  for explicit targets of at most 16 addresses, e.g. a host only `--arp` found.

## 0.42.0 — 2026-11-19
- A ping sweep marks the known hosts inside its targets that did not answer with `missing_since` ([#127](https://github.com/mhaluska/homelab-manager-skill/issues/127)),
  and any scan they answer clears it. `drift.md` and OVERVIEW.md list these hosts apart from current devices, with
  the date they went missing and when they were last seen, so an old DHCP address no longer looks like a live
  unmanaged device. The `services` and `os` profiles never set the mark: with `--open`, nmap leaves out hosts that
  are up but have no open ports. `nmap_scan.py --forget-missing DAYS [--dry-run] [--site N]` scans nothing: it
  drops the hosts missing for more than DAYS days.
- `nmap_scan.py --site <name>` without targets: a repo's only site, when it has no `ranges`, scans every range in
  `network.authorized_ranges` ([#125](https://github.com/mhaluska/homelab-manager-skill/issues/125)). Next to other sites, a site without `ranges` is still refused. With neither
  targets nor `--site`, the guard now says how to fix the command.
- `issues.py report` sanitises every title, body and comment before printing the `Redacted:` summary, and sends
  that exact text. A real send now reports the same redactions as `--dry-run` instead of "no site identifiers
  found" ([#126](https://github.com/mhaluska/homelab-manager-skill/issues/126)).

## 0.41.0 — 2026-11-19
- `network.excluded_hosts` and `discovery.ignore_unmanaged` accept last-octet ranges such as `10.0.20.101-254`
  ([#124](https://github.com/mhaluska/homelab-manager-skill/issues/124)), plain or as `{ip, site}`; they are kept as written and become the exact CIDR blocks when a scan
  runs. A named `ignore_unmanaged` device stays one address, and `authorized_ranges` stays IPs and CIDRs.
- `init_repo.py` and `config_set.py` stop with "yq is not installed (brew install yq)" before writing anything
  ([#119](https://github.com/mhaluska/homelab-manager-skill/issues/119)), `--dry-run` included, instead of crashing halfway through a scaffold. Every script finds `yq` the
  same way (PATH, then Homebrew's).
- Repos without Proxmox: `check_env.py` reports the tools of disabled components as not needed instead of missing
  ([#120](https://github.com/mhaluska/homelab-manager-skill/issues/120)); `drift_report.py` leaves out the Proxmox snapshot and OpenTofu rows and loads no state, so
  `--no-tofu` isn't needed, and checks inventory hosts against the network scan alone; OVERVIEW.md's Sources and
  At a glance don't ask for a Proxmox snapshot ([#123](https://github.com/mhaluska/homelab-manager-skill/issues/123)).
- `nmap_scan.py` recognises macOS from nmap's `ostype` (`Mac OS X`) and counts bare `rtsp` ports once per host,
  so a Mac with AirPlay Receiver (rtsp on 5000 and 7000) is no longer guessed as a camera ([#121](https://github.com/mhaluska/homelab-manager-skill/issues/121)).
- `ssh_probe.py` warns when there is no SSH key to offer (empty ssh-agent, no key file, honouring `IdentityAgent`)
  and reports `auth failed (no SSH key loaded — ssh-add …)` instead of suggesting `--user` ([#122](https://github.com/mhaluska/homelab-manager-skill/issues/122)).

## 0.40.0 — 2026-11-19
- `nmap_scan.py --site <name>` without targets ([#118](https://github.com/mhaluska/homelab-manager-skill/issues/118)) scans the site's `ranges` that lie inside
  `network.authorized_ranges` (a partly authorized range: its authorized parts; neighbouring authorized ranges stay
  separate targets) and lists the ranges it left out instead of refusing the whole scan. Explicit targets outside
  the authorized ranges are still refused; the guard hook makes the same computation. The upgrade notes
  `overview-tls-certificates` and `network-scans-per-site` give this exact per-site command.

## 0.39.0 — 2026-11-19
- OVERVIEW.md lists BMCs as **Server hardware** ([#117](https://github.com/mhaluska/homelab-manager-skill/issues/117)), a per-site table right after the Proxmox nodes: server, BMC,
  model, address, firmware, health (with its accepted causes), power, last seen. A BMC belongs to the server named
  by its host var `bmc_of`, else by its name (`bmc-<host>`, `<host>-bmc`, `<host>-ipmi`) when that host is in the
  inventory or a Proxmox node. The rest of the old section is **Network devices and appliances** (RouterOS, UniFi,
  QNAP NAS, other appliances); the site map still shows every device on its VLAN, and Health's "see …" wording
  names the new sections.
- `issues.py compact [--older-than DAYS] [--apply]` ([#116](https://github.com/mhaluska/homelab-manager-skill/issues/116)): resolved entries keep their heading, metadata, status
  line and resolution note in skill_issues.md; their details move to `docs/skill-issues-archive.md` (appended, never
  discarded), so IDs are never reused and `reopen`, `add` with a key and `report` keep working. A dry run without
  `--apply`; by default every resolved entry (`--older-than` limits it to those resolved that long ago). Not
  automatic: `fixed --apply` says when resolved details exceed 50 KB. Resolved rows of the summary table are
  collapsed into a `<details>` block.
- Upgrade note: `overview-server-hardware` (set `bmc_of` for a BMC whose server isn't found by name).

## 0.38.0 — 2026-11-18
- OVERVIEW.md covers recovery, dependencies, exposure and expirations ([#89](https://github.com/mhaluska/homelab-manager-skill/issues/89)), only from data the
  repository records, nothing guessed from names:
  - **Last backup**: a Guests column, and under Backups the guests in a job with no successful backup within
    `overview.backup_max_age_days` (homelab.yaml, default 7) or whose newest backup failed; counted in At a glance.
  - **Start order**: each node's autostart guests in the order Proxmox starts them (`startup` order, then VMID;
    HA-managed ones by the HA manager), the cluster's quorum, the running guests nothing starts again, and what each
    guest does for others (gateway of VLANs, storage server, cluster member, critical).
  - **If it goes down**: per Proxmox node its running guests and what they serve; per `network.vlans` gateway that
    is no guest there its VLANs; per storage server its Proxmox storages and the guests with disks or ISOs there;
    per NAS its containers and what they serve.
  - **Port forwards**: enabled RouterOS dst-nat rules with every matcher and the target's name, and the public
    addresses on RouterOS interfaces (other gateways and tunnels are not covered, and the page says so).
  - **Access**: per known host the SSH command as Ansible connects, web UI links and other services.
  - **Expirations**: CHR licences, Proxmox VE subscriptions, node web certificates and the TLS certificates nmap read,
    soonest first; within 30 days is a warning. Ages and expiries are judged against the newest data, not today, so
    the page still changes only with the data. Domain registrations are not looked up.
  - "What changed" was declined: OVERVIEW.md is committed with the change it describes, so it can't list that
    commit; `git log` is the record.
- `proxmox_inventory.py` records each node's subscription (status, level, next due date, never the key) and web UI
  certificate, and the server of each network storage. `--details` also records each guest's newest successful
  backup and a newer failure from the nodes' vzdump task logs: the read-only token can't list backup volumes (that
  needs VM.Backup), but reads task logs with Sys.Audit.
- `routeros_audit.py` also reads the NAT rules (`/ip firewall nat print`, read-only).
- `nmap_scan.py`: the `services` and `os` profiles run nmap's `ssl-cert` script (category safe: it reads the
  certificate of a port nmap identified as TLS) and keep each port's certificate subject, issuer, names and expiry
  (`tls`) and whether it is TLS (`tunnel`).
- OVERVIEW.md reads `qnap-containers.json` in the layout `qnap-containers.yml` writes (`hosts.<nas>.containers`,
  the layout of containers.json): the NAS containers were missing from Containers and their addresses were unknown.
- Upgrade notes: `overview-recovery-proxmox`, `overview-port-forwards`, `overview-tls-certificates` (regenerate).

## 0.37.0 — 2026-11-18
- OVERVIEW.md shows every item of a list cell ([#115](https://github.com/mhaluska/homelab-manager-skill/issues/115)): an Ansible group lists all its members (no cap at 12), and
  no name, port mapping or address is cut in half by the cell length limit; each item is escaped and limited on
  its own.
- `bmc-info.yml` records why a BMC's health is not OK ([#103](https://github.com/mhaluska/homelab-manager-skill/issues/103)): `health_causes` lists `chassis_intrusion` (the
  chassis intrusion sensor, read from Redfish PhysicalSecurity) and every component not OK, and `intrusion` keeps
  the sensor state. Supermicro's invalid UTF-8 chassis JSON is read as raw bytes and parsed leniently. The host var
  `bmc_health_accept` (e.g. `[chassis_intrusion]`) accepts a known cause: OVERVIEW.md shows the health as accepted
  and counts no warning; a new cause still warns.
- OVERVIEW.md identifies network devices from facts ([#104](https://github.com/mhaluska/homelab-manager-skill/issues/104), [#105](https://github.com/mhaluska/homelab-manager-skill/issues/105)): Model is the host var `hm_model`, else the
  audit, controller, BMC or QNAP data, else what `ssh_probe.py` read, else the Proxmox guest the device runs as; a
  RouterOS CHR shows as `CHR (VM <vmid> on <node>)`. An nmap OS guess is never a model, only "nmap guess: …" in
  State. The OS column of "Other scanned addresses" is "OS guess (nmap, match %)"; on tied matches a vendor/product
  match beats a generic "Linux x - y", and the MAC vendor is shown in "Looks like".
- At a glance lists every warning category Health shows, most severe first ([#108](https://github.com/mhaluska/homelab-manager-skill/issues/108)): BMCs not OK (unless
  accepted), RouterOS findings of medium severity and above, failed update checks, hosts with security updates,
  guests in no backup job, full storage, node memory. Before, only capacity and backup coverage were counted.
- OVERVIEW.md has a Contents list ([#113](https://github.com/mhaluska/homelab-manager-skill/issues/113)): every section and each site's sub-sections, with anchors that work on
  GitHub and GitLab (with several sites the sub-sections are named "Guests (home)", so they are unique); each site
  ends with "↑ Contents", At a glance links to Health, and Guests, Containers and Other scanned addresses tables
  longer than 15 rows are collapsed with their row count.
- Upgrade notes: `bmc-health-causes` (template), `bmc-health-causes-refresh` (regenerate).

## 0.36.0 — 2026-11-18
- OVERVIEW.md counts every NIC of a guest in the VLAN table and the site map ([#107](https://github.com/mhaluska/homelab-manager-skill/issues/107)): a router or firewall VM
  shows on each VLAN it has a NIC in again (a regression in 0.34.0), a tagged VLAN missing from `network.vlans` is
  shown, and untagged NICs are grouped per bridge ("untagged on vmbr1"). The Guests table keeps one NIC per guest.
- OVERVIEW.md wording ([#109](https://github.com/mhaluska/homelab-manager-skill/issues/109)): "1 node", "1 guest"; the Sites map draws no links between sites (the repository
  has none to show); a site without VLANs says "flat network (untagged)"; a backup job without a comment is named by
  schedule and storage whatever its id (Proxmox's `backup-xxxxxxxx-xxxx` ids were shown raw); a collapsed list
  shows which known host each scanned address was attributed to.
- `overview.py` and `drift_report.py` resolve scanned addresses the same way ([#106](https://github.com/mhaluska/homelab-manager-skill/issues/106)): `discovery.ignore_unmanaged`
  in every form (plain, `{ip, site}`, `{ip, name, mac}`) keeps an address out of OVERVIEW.md's "Other scanned
  addresses", and the drift report counts an audited RouterOS device's interface addresses (routeros.json) as the
  router's and lists them, so they no longer need copying into `hm_extra_ips`.
- `ssh_probe.py`: a failed probe keeps the last good facts of the host in network.json and records `last_error`,
  `last_error_at` and `last_error_user` beside them; a good probe clears them ([#110](https://github.com/mhaluska/homelab-manager-skill/issues/110)).
- `routeros_audit.py` judges free flash by device class ([#112](https://github.com/mhaluska/homelab-manager-skill/issues/112)): on 16 MiB flash a few MiB free is normal on
  RouterOS 7 and is no finding; less than `routeros_audit.min_free_flash` (homelab.yaml, default `512KiB`) is
  `info`; larger flash under 10 % or 5 MiB is `low` (was `medium`). `--recompute` applies the rules to
  routeros.json without connecting.
- A script from a plugin version older than the repository's `upgrades.reviewed` refuses to write repo files and
  names the version to use; read-only scripts and `issues.py` only warn ([#111](https://github.com/mhaluska/homelab-manager-skill/issues/111)). The plugin cache keeps old
  versions, and a session that started on one undid a newer version's OVERVIEW.md.
- `issues.auto_send: true` in homelab.yaml (only on the user's request; the guard asks when it is set) lets
  `issues.py report` send without the guard's prompt; raw `gh issue` writes still ask ([#114](https://github.com/mhaluska/homelab-manager-skill/issues/114)).
- Upgrade notes: `routeros-flash-findings` (regenerate).

## 0.35.0 — 2026-11-18
- `proxmox.endpoint` (and `sites[].proxmox.endpoint`) takes several addresses in priority order, as a YAML list or
  comma-separated ([#98](https://github.com/mhaluska/homelab-manager-skill/issues/98)). `proxmox_inventory.py`, `pve_snapshot.py`, `pve_guest.py` and `with_secrets.py`
  (OpenTofu, Packer) use the first that accepts a connection and say when it isn't the first; a refused token or
  certificate does not move on. `check_env.py` checks each (`proxmox:tls#N`): one that is down is a warning while
  another answers. A single URL works as before. references/proxmox.md "API endpoints".
- Known unmanaged devices get a name ([#100](https://github.com/mhaluska/homelab-manager-skill/issues/100)): `discovery.ignore_unmanaged` takes `{ip, name, mac}` (`site`
  optional). The drift report lists them as known devices and recognises one by MAC at a new DHCP address;
  OVERVIEW.md shows them under Network devices instead of "Other scanned addresses".
  `routeros_audit.py --leases` reads the routers' DHCP leases and ARP table and proposes names for unknown scanned
  addresses (lease comment, else host-name, reduced to plain characters) with the `config_set.py` command to record
  the ones the user confirms; leases and ARP are not kept in routeros.json.
- `docker-containers.yml` and `qnap-containers.yml` record each Compose project's working directory and config files
  ([#102](https://github.com/mhaluska/homelab-manager-skill/issues/102)); OVERVIEW.md has a Compose column. references/discovery.md: a container with Compose labels is
  stopped, started or recreated only through `docker compose` in its working directory, never plain `docker`.
- OVERVIEW.md lists a NAS Docker container's networks as text instead of a Python list.
- Upgrade notes: `containers-compose-paths` (template, edited copies), `containers-compose-refresh` (regenerate).

## 0.34.1 — 2026-11-18
- `ssh_probe.py` no longer uses a Jinja template from the inventory as the SSH user ([#101](https://github.com/mhaluska/homelab-manager-skill/issues/101)): an
  `ansible_user` such as `"{{ homelab_admin_user | default(omit) }}"` (ansible-inventory does not render templates)
  is skipped, so the user comes from `defaults.admin_user`.
- `config_set.py` selects a list entry by name or id ([#99](https://github.com/mhaluska/homelab-manager-skill/issues/99)): `'sites[offsite].proxmox.ca_cert=…'`,
  `'network.vlans[20].gw=…'`, `--delete 'network.vlans[DMZ]'`; an entry that is missing or not unique is refused,
  naming the entries. `check_env.py` prints the exact `config_set.py` command for a site's `ca_cert`.

## 0.34.0 — 2026-11-18
- OVERVIEW.md shows what the repository knows instead of raw scan output:
  - Network devices ([#94](https://github.com/mhaluska/homelab-manager-skill/issues/94)) start from the inventory groups `routeros`, `unifi`, `bmc`, `qnap` and
    `appliances`, enriched from routeros.json (model from routerboard or board-name, RouterOS version, findings),
    unifi.json, bmc.json (model, firmware, health) and updates.json (QNAP model and firmware). A device without data
    says "not audited" / "no data" with the command to run.
  - "Other scanned addresses" ([#96](https://github.com/mhaluska/homelab-manager-skill/issues/96)) lists only addresses nothing names: inventory hosts and their
    `hm_extra_ips`, Proxmox node and guest addresses (every NIC), cluster VIPs, VLAN gateways, RouterOS interface
    addresses, NAS containers and scanned hosts whose hostname is a known host's are left out (and counted). New Name
    column; OS is the best nmap match with its accuracy instead of a Python list.
  - Health ([#95](https://github.com/mhaluska/homelab-manager-skill/issues/95)) always lists Proxmox nodes and critical hosts (kernel, when checked, "up to date"), marks
    update data a week older than the newest check as stale, names inventory hosts without update data (not checked
    yet / not covered by `check-updates.yml`), and adds BMC health, RouterOS updates available and a one-line drift
    summary.
  - Guests ([#97](https://github.com/mhaluska/homelab-manager-skill/issues/97)): VLAN and IP come from the same NIC (netN in numeric order, preferring the NIC holding the
    inventory `ansible_host`); QNAP Container Station containers (qnap-containers.json) under Containers; a long
    list of ranges is a count; backup jobs show their comment (or "job N" for a generated id) and a guest count; the
    node table has PVE version, kernel and addresses.
  - The site map ([#93](https://github.com/mhaluska/homelab-manager-skill/issues/93)) groups VLANs under their gateway (`network.vlans[].gw`) in columns of five, joins
    devices to their VLAN by address and folds VLANs without guests, addresses or devices into one node: roughly as
    wide as tall instead of one long strip.
- `proxmox_inventory.py` records each node's Proxmox VE version and kernel and each backup job's comment, and a plain
  refresh keeps the guests' reported addresses along with their config; it dropped them before ([#97](https://github.com/mhaluska/homelab-manager-skill/issues/97)).
- `pve_node_plan.py` lists the node's local LVM-thin storages with the guests that stop on them and the node's
  uptime; `patch-proxmox-node.yml` refuses a pool with a health flag set or metadata 90 % used before stopping
  anything, and `-e thin_check=true` runs `thin_check` on a metadata snapshot of each active pool ([#91](https://github.com/mhaluska/homelab-manager-skill/issues/91)).
  references/patching.md "LVM-thin pools".
- `drift_report.py --stale` also reports a stale OVERVIEW.md ([#89](https://github.com/mhaluska/homelab-manager-skill/issues/89)).
- `routeros_audit.py`: an open connection to a service (a dynamic `/ip service` row) no longer counts as a second
  enabled service, so a plain-text finding is not reported twice.
- Upgrade notes: `patch-proxmox-node-lvm-thin` (template, edited copies), `inventory-node-versions` (regenerate).

## 0.33.1 — 2026-11-18
- `patch-proxmox-node.yml` no longer leaves a node's guests stopped ([#90](https://github.com/mhaluska/homelab-manager-skill/issues/90)): "Nothing runs on the node any
  more" polls `/cluster/resources` (12 × 10 s; pvestatd lags ~10 s behind a shutdown) and shares a rescue with the
  shutdowns. If either fails, the stopped guests are started again in startup order, HA maintenance is turned off
  and the run stops before the reboot, naming what still runs.
- `check-updates.yml -e target=X` keeps every play to X ([#92](https://github.com/mhaluska/homelab-manager-skill/issues/92)): the Linux play skips windows, appliances and qnap
  hosts in X; the Windows and QNAP plays run only on X's windows/qnap hosts unless `windows_target` /
  `qnap_target` are given. A single-host check no longer contacts every NAS.
- Upgrade note (template, edited copies): `patch-proxmox-node-empty-rescue`.

## 0.33.0 — 2026-11-18
- Overview page ([#87](https://github.com/mhaluska/homelab-manager-skill/issues/87)): `overview.py` writes `OVERVIEW.md` in the repository root, one readable page
  about the whole homelab from what the repo already holds (homelab.yaml, `discovery/*.json`, the managed
  inventory). Per site: a Mermaid map (routers, VLANs, Proxmox nodes with guest counts per VLAN, UniFi devices),
  VLANs with addresses used, nodes, storage (⚠ from 80 % full), guests (VLAN, IP, autostart, HA, tags), backup jobs
  and guests in none, network devices and other scanned addresses; with several sites a sites diagram first. Then
  containers, Ansible groups, clusters and critical hosts, health (pending updates, reboots, RouterOS findings,
  capacity and backup warnings, links to drift.md, guest-map.md and the latest security audit) and when each source
  was collected. Deterministic output (no "generated at" time); `--check` exits 1 when stale. Untrusted names are
  escaped for Markdown and Mermaid. New `overview.redact` in homelab.yaml masks addresses, MACs, the domain and the
  Proxmox hosts for a shared or public repo. The operating loop (step 9) regenerates it with every change.
  references/discovery.md "Overview page".
- Upgrade note (opt-in): `overview-md`.

## 0.32.0 — 2026-11-18
- Ubuntu release upgrade ([#88](https://github.com/mhaluska/homelab-manager-skill/issues/88)): `playbooks/dist-upgrade-ubuntu.yml -e target=<host>
  -e target_release=<codename>`, one release per run, one host at a time. `target_release` must be the release
  `do-release-upgrade -c` offers with `Prompt=lts` (the next LTS, from its first point release;
  `allow_non_lts=true`: `Prompt=normal`). With `--check` it is a read-only pre-flight (Ubuntu only, not a Proxmox
  node, free space, the current release patched, `dpkg --audit`, held packages, `sshd -t`, the offered release).
  The upgrade (the guard asks) sets the prompt and checks the offer (both put back on a mismatch), snapshots,
  backs up the configuration and the installed package list, and runs `do-release-upgrade -f
  DistUpgradeViewNonInteractive` in a transient systemd unit (no second sshd on port 1022, no `screen`). There is
  no reliable dry run, so a removed package matching `autoremove_protect` stops the run before the reboot. Then
  `sshd -t`, the reboot, the new release, `health_services` and failed units. references/patching.md "Ubuntu
  release upgrade".
- Upgrade note (opt-in): `dist-upgrade-ubuntu`.

## 0.31.1 — 2026-11-18
- `pve_node_plan.py` refuses a snapshot without guest config before planning ([#85](https://github.com/mhaluska/homelab-manager-skill/issues/85)): it prints only "refresh with
  `proxmox_inventory.py --details`" instead of a table listing every guest as `migrate (shared storage only)`.
  A plain `proxmox_inventory.py` run keeps each guest's config from the previous `--details` snapshot (same VMID
  and type) and stamps it `details_at`; the summary and the plan show its age.
- `patch-proxmox-node.yml` upgrade-only run ([#86](https://github.com/mhaluska/homelab-manager-skill/issues/86)): `migrated`, `ha` and `stopped_and_restored` are empty
  unless the node rebooted; the plan is reported as `planned_migrate`, `planned_ha` and `planned_stop`.

## 0.31.0 — 2026-11-18
- Debian release upgrade ([#84](https://github.com/mhaluska/homelab-manager-skill/issues/84)): `playbooks/dist-upgrade-debian.yml -e target=<host>
  -e target_release=<next codename>`, one release per run, one host at a time. With `--check` it is a read-only
  pre-flight (next release only, Debian only, not a Proxmox node, free space, the current release patched,
  `dpkg --audit`, held packages, `sshd -t`, foreign APT sources and pin files). The upgrade (the guard asks)
  snapshots the guest, backs up the APT/SSH/PAM/SSSD/Kerberos/sudo configuration, rewrites the Debian sources
  (`tasks/debian-sources.sh`; `foreign_sources=disable|keep`), stops before anything changes if the upgrade would
  remove a package matching `autoremove_protect`, runs `upgrade --without-new-pkgs` and `full-upgrade
  --force-confold` in a transient systemd unit that survives an sshd restart, checks `sshd -t` before the reboot,
  then the new release, `health_services` and failed units. Ubuntu is not covered. references/patching.md
  "Debian release upgrade".
- RouterOS management access ([#80](https://github.com/mhaluska/homelab-manager-skill/issues/80)): `routeros_audit.py` flags `ssh`, `winbox`, `www-ssl` and `api-ssl`
  without an address limit, and the MAC server, MAC Winbox or neighbour discovery on all interfaces, with the
  command that fixes it. New `playbooks/routeros-restrict-management.yml` (RouterOS 7) limits the services to the
  new `network.management_ranges` (homelab.yaml) and MAC/discovery to `routeros_management_interface_list` (per
  device), each part behind its own switch. It runs `--check` first and applies only with
  `-e homelab_read_only=false`. It refuses when its own SSH session comes from outside the ranges, so it can't
  lock Ansible out, and it reads the state back afterwards.
- QNAP NAS ([#81](https://github.com/mhaluska/homelab-manager-skill/issues/81)): `check-updates.yml` also covers the `qnap` group (raw only, reads files): the installed
  QTS / QuTS hero firmware with the time QTS last checked for a new one, and each installed app with the newest
  version for this platform in App Center's catalogue as QTS cached it, when that is newer (`pending`). The
  available firmware version stays in the QTS UI (QNAP's public feed is outdated); nothing asks QNAP's servers.
- Upgrade notes (opt-in): `dist-upgrade-debian`, `routeros-restrict-management`, `qnap-update-report`.

## 0.30.1 — 2026-11-18
- `ssh_probe.py <ip>` without `--site` files each address under its own site ([#82](https://github.com/mhaluska/homelab-manager-skill/issues/82)): its inventory host's
  `site_<name>` group, else the site whose `ranges` hold it, else the default site; a range goes to the site holding
  its first address. It logs in as `--user`, else the inventory host's `ansible_user`, else `defaults.admin_user`.
  Before, a host of another site was probed as the default user and merged into the default site's part.
- `init_repo.py --sync-managed` drops the redundant `"site"` key the 0.29.0 move left inside a site's part of
  `discovery/network.json` (the next probe or scan of that site dropped it, as an unexpected diff).
- `pve_snapshot.py <guest>` without `--site` uses the site of the guest's inventory `site_<name>` group (else of its
  `ansible_host`) instead of reporting "not a Proxmox guest" on the default site ([#83](https://github.com/mhaluska/homelab-manager-skill/issues/83)). VMIDs still use the
  default site; guests of different sites are refused.

## 0.30.0 — 2026-11-18
- RouterOS remediation ([#79](https://github.com/mhaluska/homelab-manager-skill/issues/79)): `playbooks/routeros-disable-services.yml` disables the plain-text IP
  services `routeros_audit.py` flags (`routeros_disable_services`, default `api`, `www`; never `ssh`). Run it with
  `--check` first. It changes nothing unless run with `-e homelab_read_only=false`, and it reads the services
  again afterwards. The audit report prints the command for each device in the inventory. `requirements.yml`
  gains `ansible.netcommon` and `community.routeros`.
- Guard: a playbook run with `homelab_read_only=false` asks, unless it is in `--check` mode.
- QNAP NAS ([#78](https://github.com/mhaluska/homelab-manager-skill/issues/78)): a `qnap` group (`group_vars/qnap.yml`, raw only) and the read-only
  `playbooks/qnap-containers.yml`. It lists Container Station's LXD instances and Docker containers into
  `discovery/qnap-containers.json` (the `containers.json` layout), so the drift report lists their addresses as
  containers.
- Upgrade notes (opt-in): `routeros-disable-services`, `qnap-containers`.

## 0.29.1 — 2026-11-18
- `init_repo.py --sync-managed` no longer says "has local edits, so --sync-managed did not replace it" about a
  file the same run replaces ([#76](https://github.com/mhaluska/homelab-manager-skill/issues/76)). A note about several files stays a suggestion while an edited one is
  left and names only those: `host-files-site-tag` now checks `check-updates.yml`, `docker-containers.yml` and
  `bmc-info.yml`, not only the first. Upgrade notes get an optional `edited` sentence, and `file_lacks` takes a
  list of `[path, text]` pairs.
- UniFi controllers without API keys ([#77](https://github.com/mhaluska/homelab-manager-skill/issues/77)): `unifi-info.yml` takes `unifi_auth: login` (in
  `group_vars/unifi.yml`) for a self-hosted UniFi Network application with no Integrations page. It reads the
  classic API with a read-only local admin (`secrets.unifi`, kind `user_password`, env `UNIFI`;
  `unifi_controller_url`) and logs out at the end. It writes the same per-site part of `discovery/unifi.json`,
  with only the device fields the Integration API reports (no device keys). `api_key` stays the default.
- `unifi-info.yml` no longer fails on its first run, before `discovery/unifi.json` exists. `bmc-info.yml` no
  longer stops at a Redfish sensor without `Status`.
- Guard: write requests to the classic UniFi API (`/api/s/<site>/cmd|rest|set|upd|group`) ask, like
  Integration API writes.
- Upgrade notes: `unifi-per-site` keeps a classic-login copy on `unifi_auth: login` instead of an API key the
  controller can't create; `unifi-login-mode` offers the template to repos that adapted their own copy.

## 0.29.0 — 2026-11-18
- Discovery files never carry a site in their name ([#75](https://github.com/mhaluska/homelab-manager-skill/issues/75)): one file per kind with every site inside.
  `proxmox.json`, `network.json`, `pve-patch.json` and `unifi.json` hold `{"sites": {"<site>": …}}` (a repo
  without `sites:` uses `default`); each script writes only its site's part and keeps the others. Replaces
  `proxmox-<site>.json`, `network-<site>.json` and `pve-patch-[<site>-]<node>.json` with its `-state.json`
  (the state before patching is now `state_before` in the node's plan). Files keyed by inventory host
  (`updates`, `containers`, `bmc`, `routeros`) give each host its `site`. The site name `default` is reserved
  for the default site.
- `init_repo.py --sync-managed` moves existing per-site files into the new ones; a file still in the old
  layout is read as the default site's.
- Upgrade notes (copies with local edits): `patch-proxmox-node.yml` (reads `pve-patch.json`), `unifi-info.yml`,
  the host `site` tag in `check-updates.yml` / `docker-containers.yml` / `bmc-info.yml`, `discovery/README.md`.

## 0.28.1 — 2026-11-18
- BMC playbook keeps the vendor workarounds of #32 ([#74](https://github.com/mhaluska/homelab-manager-skill/issues/74)): `bmc-info.yml` reads one Redfish category per
  call, so a BMC that refuses one (iLO 4 has no UpdateService, Supermicro X10 wants a DCMS licence for it) still
  reports the rest and the refusal lands in its `errors`; unreadable chassis data (invalid UTF-8 in `Chassis/1`)
  falls back to reading Thermal/Power directly; power draw prefers `PowerMetrics.AverageConsumedWatts`; BMC and
  BIOS versions come from Manager/System. `discovery/bmc.json` gets a fuller summary: model, power state,
  health, firmware, CPUs/RAM, power draw, hottest sensor, PSUs and components not OK.
- BMCs with their own account: `bmc_secret_env` in host vars names the secret's env (`group_vars/bmc.yml`).
- Upgrade note (repos with the 0.28.0 `bmc-info.yml` and local edits): take the template; `bmc-one-file` now
  says the template keeps these workarounds.

## 0.28.0 — 2026-11-18
- Discovery layout ([#73](https://github.com/mhaluska/homelab-manager-skill/issues/73)): `discovery/README.md` lists every file the scripts and playbooks write there, with the
  naming rule: a per-site file (`proxmox`, `network`, `pve-patch`) has no site in its name for the default site
  and the site's name for the others; files keyed by inventory host (`updates`, `containers`, `bmc`, `unifi`,
  `routeros`) hold every site in one file. A test keeps the README complete. Not renamed: the proposed
  `<site>-<kind>` names for every file, including the default site.
- Upgrade note (repos whose `bmc-info.yml` writes one file per BMC): replace it with the template, which merges
  every BMC into `discovery/bmc.json`, and remove the per-BMC files.
- Upgrade note (repos with an edited older `discovery/README.md`): replace it with the template; unedited copies
  are replaced by `--sync-managed`.

## 0.27.0 — 2026-11-18
- Sites: network scans know their site ([#72](https://github.com/mhaluska/homelab-manager-skill/issues/72)). `nmap_scan.py --site NAME` and `ssh_probe.py --site NAME` write
  `discovery/network-<name>.json` for a site other than the default (which keeps `network.json`) and warn about
  targets outside that site's `ranges`. The drift report lists unmanaged devices per site, checked against that
  site's inventory hosts, guests and ignores; `guest_map.py` and issue redaction read every site's file. The
  guard knows `--site` takes a value.
- Sites: `network.excluded_hosts` and `discovery.ignore_unmanaged` accept `{ip, site}` entries next to plain
  addresses ([#66](https://github.com/mhaluska/homelab-manager-skill/issues/66)), for sites that reuse the same private ranges. A scan without `--site` applies every site's
  exclusions, so it never excludes less than intended. `check_env.py` warns about plain entries inside ranges two
  sites share.
- Upgrade note (repos with two or more sites): rescan the other sites with `--site`.

## 0.26.0 — 2026-11-18
- Sites: the default site is explicit from the start ([#65](https://github.com/mhaluska/homelab-manager-skill/issues/65)). New `init_repo.py --name-default-site NAME
  [--steps ranges,vlans,group] [--dry-run]` names `sites[0]`, proposes its `ranges` from `authorized_ranges` and
  the VLAN CIDRs, tags VLANs without a site with it and adds `site_<name>` to `hosts.yml` with every inventory
  host in no site group. Setup runs it; `--add-site` points at it when the default site isn't explicit yet.
  `config_set.py 'network.vlans+=…'` tags a new VLAN with the only site, and asks for one when there are several.
- Sites: with two or more, `check_env.py` (`sites:ambiguous`) and the drift report ("Site ambiguity") flag what
  "no site" leaves open ([#63](https://github.com/mhaluska/homelab-manager-skill/issues/63)): VLANs without a site, a VLAN name shared by entries not all tied to one site,
  overlapping or missing site `ranges`, inventory hosts in no site group (parent groups now count) and
  `clusters:` groups across sites. `network.vlans` takes `site: all` for a VLAN every site has on purpose
  (`all` is no longer a valid site name).
- Upgrade note (repos with two or more sites): make the default site explicit with `--name-default-site`.

## 0.25.0 — 2026-11-18
- `issues.py fixed --github` also lists reported entries whose GitHub issue was closed as not planned or as a
  duplicate ([#69](https://github.com/mhaluska/homelab-manager-skill/issues/69)), apart from the fixed ones, with the follow-up issues a maintainer named when closing
  (split into …) and a ready `resolve` command. `--apply` never resolves them: the user decides. Only issue
  numbers from the owner's, members' or collaborators' comments are read, never comment text.
- Sites ([#64](https://github.com/mhaluska/homelab-manager-skill/issues/64)): the default site's Proxmox may be described in `sites[0].proxmox` like every other site's
  (the top-level `proxmox:` block stays valid; one of the two). Once the default site has a name,
  `tofu_to_inventory.py` puts its hosts in `site_<default>` like `proxmox_to_inventory.py`, and
  `init_repo.py --add-site <default>` writes `group_vars/site_<default>.yml`.
- `routeros_audit.py`:
  - kept only the first character of the identity (and could cut other values) on RouterOS 7 ([#70](https://github.com/mhaluska/homelab-manager-skill/issues/70)):
    without a pty RouterOS wraps output at a width of 1. It logs in as `<user>+ct512w` (the user from `ssh -G`
    when not given) and the parser joins wrapped values.
  - the CHR licence finding used `next-renewal-at`, the next automatic renewal attempt, as the deadline
    ([#71](https://github.com/mhaluska/homelab-manager-skill/issues/71)), so every healthy CHR was flagged for a month. It uses `deadline-at` (high once passed, medium
    within 30 days) and flags a renewal only once it is overdue.

## 0.24.0 — 2026-11-18
- `init_repo.py --sync-managed` replaces a template file you never edited with the current one instead of
  suggesting a manual merge ([#68](https://github.com/mhaluska/homelab-manager-skill/issues/68)). It knows every released version of each template file
  (`assets/template-history.json`, git blob hashes), adds new template files the replaced one uses (such as
  `tasks/restart-check.yml`), and lists the upgrade notes the replacement settles, with any step still left.
  Files with local edits, new opt-in files, `homelab.yaml`, `skill_issues.md` and `docs/proxmox-tokens.md` are
  never replaced.
- Upgrade suggestions stay offered until each is applied or declined ([#67](https://github.com/mhaluska/homelab-manager-skill/issues/67)): `--sync-managed` had recorded
  `upgrades.reviewed` as soon as it listed them, so a postponed one was never offered again. New
  `upgrade_notes.py --decline ID` / `--done ID` (`upgrades.declined`, `upgrades.done` in homelab.yaml);
  `upgrades.reviewed` moves only when none is left.
- Upgrade note: run `upgrade_notes.py --all` once to find suggestions an earlier run hid.

## 0.23.0 — 2026-11-18
- Guard: a Python script or heredoc is checked by the commands it actually starts ([#60](https://github.com/mhaluska/homelab-manager-skill/issues/60)): `subprocess`,
  `os.system` and `exec*` calls and nmap argv lists, with the line named in the reason. The word nmap in strings,
  comments or column labels is no scan any more, and a heredoc fed to a script (`python3 issues.py add <<EOF`) is
  data, not code. nmap targets only known at run time ask.
- Guest addresses ([#56](https://github.com/mhaluska/homelab-manager-skill/issues/56), [#61](https://github.com/mhaluska/homelab-manager-skill/issues/61)): `proxmox_inventory.py --details` lists an LXC container's
  configured `ip=` next to what Proxmox reports (one address per interface, so a keepalived VIP could hide the
  container's own) and marks the others `extra`. `proxmox_to_inventory.py` picks `ansible_host` on a NIC of the
  guest's config (by MAC), inside the site's ranges / `authorized_ranges`, not on a tunnel, bridge or container
  interface (WireGuard, Docker), instead of the lowest address.
- `patch-linux.yml`:
  - autoremove is simulated first and skipped on a host (reported, not failed) when it would remove a package
    matching `autoremove_protect` (SSSD, NSS/PAM, Kerberos, sudo, SSH, systemd, networking) or more than
    `autoremove_max` (20) packages ([#58](https://github.com/mhaluska/homelab-manager-skill/issues/58)): a removed `freeipa-client` had left SSSD autoremovable.
  - free space on `/`, `/var` and `/boot` of every target is checked before anything is snapshotted or patched
    (`patch_min_free_mb`, `patch_min_free_boot_mb`; `-e clean_cache=true` cleans the package cache first)
    ([#57](https://github.com/mhaluska/homelab-manager-skill/issues/57)).
  - a Proxmox LXC guest that stays stopped after its in-guest reboot is started once through the API (with
    `hm_scripts`, after `lxc_reboot_timeout`) instead of failing after 900 s ([#59](https://github.com/mhaluska/homelab-manager-skill/issues/59)).
- `check-updates.yml` reports `autoremove_packages`, `autoremove_protected`, `free_mb` and `low_space`.
- `pve_snapshot.py rollback` starts a guest that was running again and prints its final status (`--no-start`);
  new `pve_guest.py status|start` ([#59](https://github.com/mhaluska/homelab-manager-skill/issues/59)).
- New `guest_map.py` ([#62](https://github.com/mhaluska/homelab-manager-skill/issues/62)): `discovery/guest-map.md`, every guest NIC with VLAN, bridge and addresses
  (config, agent, LXC, RouterOS by MAC), with findings: addresses outside their VLAN's cidr, unknown tags, NICs
  without an address, stale or VIP `ansible_host`, VMIDs off `vmid_scheme`. The drift report points to it.
- Upgrade notes for `patch-linux.yml` and `check-updates.yml`: `init_repo.py --sync-managed`.

## 0.22.0 — 2026-11-18
- `patch-linux.yml` waits for slow services after a reboot ([#53](https://github.com/mhaluska/homelab-manager-skill/issues/53)):
  it waits until the boot has finished (`systemctl is-system-running`), and `health_services` units still
  `activating` get time to come up, both up to `health_timeout` seconds (default 300, group_vars or `-e`).
  A unit that ends `failed` still fails at once.
- Storage for LXC and per node ([#54](https://github.com/mhaluska/homelab-manager-skill/issues/54)):
  - `homelab.yaml`: `proxmox.lxc_storage` (LXC root filesystems; empty = `default_storage`) and `proxmox.nodes`
    for a node whose storage differs (a cluster without shared storage, one node on LVM among ZFS nodes);
    also under `sites[].proxmox`.
  - OpenTofu environment: `defaults.lxc_datastore` and `defaults.node_datastores`; a listed node takes VM, LXC
    and base image storage from its entry. VMs may name `template_node` (clone there, then migrate: same
    storage name on both nodes); a node with other storage gets its own template.
  - The drift report's new Storage section lists storage a node lacks or that doesn't take `images` / `rootdir`.
- Upgrade notes for `patch-linux.yml` and the OpenTofu environments: `init_repo.py --sync-managed`.

## 0.21.0 — 2026-11-17
- Sites, part 2 ([#52](https://github.com/mhaluska/homelab-manager-skill/issues/52)): provisioning and node patching at other sites.
  - `init_repo.py --add-site N` scaffolds the site's OpenTofu environment `tofu/environments/N` (its own state)
    and `group_vars/site_N.yml`. `with_secrets.py` sets `TF_VAR_proxmox_site` / `PKR_VAR_proxmox_site` from the
    token's site, and a `site.tf` in each environment refuses a plan with another site's token.
  - `tofu_init.py --site N`, `tofu_to_inventory.py --site N` (→ `tofu_hosts-N.yml`, hosts in `site_N`; another
    environment no longer overwrites `tofu_hosts.yml`). A set `opentofu.local.path` / `opentofu.s3.key` must
    contain `{env}` once there are several environments, so they never share a state.
  - The drift report compares each site with its own state; `check_env.py` checks each site's environment.
  - VMIDs: `--next-vmid … --site N` uses that site's snapshot and environment; a site may set its own
    `vmid_ranges`, `vmid_scheme` and `templates`. `network.vlans` entries may name a `site`.
  - Packer: `packer/linux/site-N.pkrvars.hcl` with `site = "N"`; a token of another site fails the build.
  - `pve_node_plan.py --site N` (→ `pve-patch-N-<node>.json`); `patch-proxmox-node.yml` takes the plan of the
    node's site and supports standalone nodes (no cluster).
- Upgrade notes for `patch-proxmox-node.yml` and the Packer template: `init_repo.py --sync-managed`.

## 0.20.0 — 2026-11-17
- Sites ([#52](https://github.com/mhaluska/homelab-manager-skill/issues/52), part 1): new optional `sites:` in homelab.yaml for more than one location (a rented server,
  family's house), the default site first; each other site may have its own `proxmox` block with its own tokens,
  a `label` and its network `ranges`. Inventory hosts belong to a site through the Ansible group `site_<name>`
  (none: the default site), so plays can target a site (`-e target='site_offsite:&linux'`).
  - `proxmox_inventory.py --site N` / `--all-sites` → `discovery/proxmox-<site>.json`;
    `proxmox_to_inventory.py --site N` drafts into `site_<name>`.
  - `pve_snapshot.py --site N`; `patch-linux.yml -e snapshot=true` checks and snapshots each guest on its own
    site. `with_secrets.py` connects to the site whose tokens name the secret.
  - The drift report covers every site (`<site>/<vmid>`, as VMIDs repeat), labels devices by site ranges and
    flags hosts in several site groups or in a group with no site; `check_env.py` checks TLS per site.
  - `config_set.py` refuses invalid site names; `issues.py` redacts every site's names, endpoints and data.
  - Not yet: OpenTofu, Packer, VMID allocation and node patching for other sites (part 2).
- Upgrade note for `patch-linux.yml`: `init_repo.py --sync-managed`.

## 0.19.0 — 2026-11-17
- LXD/Incus snapshots ([#44](https://github.com/mhaluska/homelab-manager-skill/issues/44)): new `lxd_snapshot.py list|check|create|delete|restore <host…>` for containers
  on a plain LXD/Incus host or a QNAP NAS (Container Station). Host vars: `lxd_host` (and optional `lxd_instance`,
  `lxd_project`) on the instance; `lxd_snapshots: true` on its host opts that appliance in (optional `lxd_cli`,
  `lxd_sudo`). It uses `<cli> query` over SSH, so LXD and Incus behave alike. check reports the storage driver,
  `dir` pools too full for the copy, disks the snapshot doesn't contain and scheduled snapshots; restore refuses
  on ZFS while newer snapshots exist.
- `patch-linux.yml -e snapshot=true` snapshots hosts with `lxd_host` with it, after the same pre-flight check
  as Proxmox guests.
- Guard: asks before `lxd_snapshot.py delete|restore` and before `lxc`/`incus` delete, restore or API writes
  (`query -X PUT|PATCH|DELETE`), also over SSH.
- TrueNAS and Synology are out of scope (references/patching.md "LXD/Incus instances").
- Upgrade note for `patch-linux.yml`: `init_repo.py --sync-managed`.

## 0.18.0 — 2026-11-17
- Snapshot pre-flight ([#49](https://github.com/mhaluska/homelab-manager-skill/issues/49)): new read-only `pve_snapshot.py check <guests> [--json]` reports every guest
  (ok, not a Proxmox guest, or not snapshottable with the reason, e.g. a bind or device mount point).
  `patch-linux.yml -e snapshot=true` runs it for all targets before the first batch and refuses with the list;
  `-e snapshot_missing=skip` patches those hosts without a snapshot. patching.md describes LXD/Incus snapshots by
  hand ([#44](https://github.com/mhaluska/homelab-manager-skill/issues/44)).
- Containers after patching ([#50](https://github.com/mhaluska/homelab-manager-skill/issues/50)): `patch-linux.yml` fails a host whose Docker/Podman containers ran before
  the update and don't run after it; Docker containers that stay down first get one restart of containerd and
  then Docker (needed after a containerd upgrade).
- Failed units ([#51](https://github.com/mhaluska/homelab-manager-skill/issues/51)): `patch-linux.yml` compares failed units by name, and doesn't count units that fail on
  every boot in LXC containers or are listed in the new `failed_units_ignore` (group_vars). The message names
  oneshot units that may fail on every boot.
- Fix ([#48](https://github.com/mhaluska/homelab-manager-skill/issues/48)): `check-updates.yml` writes `discovery/updates.json` also when run with `--limit` (`-l <host>`).
- Upgrade notes for the playbooks and `failed_units_ignore`: `init_repo.py --sync-managed`.

## 0.17.0 — 2026-11-17
- Patching batches ([#45](https://github.com/mhaluska/homelab-manager-skill/issues/45)): `patch-linux.yml` takes the batch size for independent hosts from new
  `ansible.patch_serial` in homelab.yaml (new repos: 5; unset: 1), or `-e patch_serial`. Cluster members,
  `patch_requires_approval` hosts and runs with hooks always go one at a time; a larger `-e patch_serial` is refused.
- Old kernels ([#46](https://github.com/mhaluska/homelab-manager-skill/issues/46)): `patch-linux.yml` autoremoves (apt and dnf) after the reboot, when the old kernel is no
  longer running (`-e autoremove=false` skips it); `-e purge=true` also purges configuration left by removed
  Debian packages. `check-updates.yml` reports `autoremovable` and `config_leftovers`.
- Fix ([#43](https://github.com/mhaluska/homelab-manager-skill/issues/43)): `check-updates.yml` writes failed and unreachable hosts to `discovery/updates.json` with `error`
  and `last_ok_at`, and lists them at the end; Debian package lists are refreshed with `apt-get`, so archived
  releases that can't install `python3-apt` still report.
- Fix ([#41](https://github.com/mhaluska/homelab-manager-skill/issues/41)): `proxmox_inventory.py` stores backup job `vmid`/`exclude` as lists of IDs, no longer cut at 200
  characters; `drift_report.py` warns about cut-off lists in older snapshots instead of reporting covered guests
  as unbacked, and honours per-job `exclude` and pool jobs.
- Backup jobs ([#42](https://github.com/mhaluska/homelab-manager-skill/issues/42)): references/proxmox.md "Backup jobs" (import the job as `proxmox_backup_job`, or the GUI);
  `docs/proxmox-tokens.md` offers an optional `Datastore.Allocate` grant on the backup storage only. The drift
  report points there.
- Containers ([#40](https://github.com/mhaluska/homelab-manager-skill/issues/40)): new read-only `playbooks/docker-containers.yml` (Docker/Podman containers and Kubernetes
  runtimes → `discovery/containers.json`). The drift report lists container addresses, also from hand-written
  `discovery/<nas>-containers.json`, instead of calling them unmanaged; discovery.md covers NAS container hosts.
- Fix ([#47](https://github.com/mhaluska/homelab-manager-skill/issues/47)): `issues.py report` no longer redacts plain words a site also uses as names ("storage", "host") in
  running text, never redacts inside a placeholder (`<<host>>`), lists the plain words it redacted, and takes
  `--keep WORD`.
- Upgrade notes for the playbooks, `ansible.patch_serial` and the token doc: `init_repo.py --sync-managed`.

## 0.16.0 — 2026-11-17
- Language: new `site.language` in homelab.yaml (setup asks, or takes the language the user writes in). Claude
  replies and writes docs, commit messages and new code comments in it; identifiers and plugin-managed files
  stay English. Skill issues are always English: `issues.py add`/`report` refuse non-English text (Claude
  translates it), and the guard denies non-English `gh issue`/`gh pr` writes to the plugin repository.
- English-only repository: a `Language check` workflow fails pull requests whose added lines, commit messages,
  title or description aren't English (`.github/check_english.py`, heuristic; `lang: allow` marks deliberate
  samples), and non-English issues get the `needs-english` label and a comment. See `CONTRIBUTING.md`.
- Fix ([#35](https://github.com/mhaluska/homelab-manager-skill/issues/35)): `check-updates.yml`, `patch-linux.yml` and `patch-proxmox-node.yml` read facts via
  `ansible_facts.*`; ansible-core 2.24 drops injected fact variables.
- Fix ([#36](https://github.com/mhaluska/homelab-manager-skill/issues/36)): `check-updates.yml` counts EL security updates from `dnf check-update --security` packages only,
  not header or metadata lines.
- Fix ([#38](https://github.com/mhaluska/homelab-manager-skill/issues/38)): new `tasks/restart-check.yml` sees a reboot is due when a newer kernel is installed (plain
  Debian has no `/var/run/reboot-required`), and lists services still running replaced binaries or libraries
  (`restart_pending`). `patch-linux.yml -e restart_services=true` restarts them when the host isn't rebooted.
- Secondary addresses ([#31](https://github.com/mhaluska/homelab-manager-skill/issues/31)): host var `hm_extra_ips` (VIPs, extra NICs) is listed in `drift_report.py` and
  no longer reported as ghost hosts; `drift_report.py --stale` tells whether the report is older than its inputs.
- Guest snapshots ([#37](https://github.com/mhaluska/homelab-manager-skill/issues/37)): new `pve_snapshot.py list|create|delete|rollback` (disk-only, waits for each Proxmox
  task); `patch-linux.yml -e snapshot=true` snapshots each Proxmox guest right before updating it. Deleting
  and rolling back need the user's yes (the guard asks).
- Rolling cluster patches ([#39](https://github.com/mhaluska/homelab-manager-skill/issues/39)): `patch-linux.yml` takes `reboot=never|if_required|always`,
  `order=vip_holder_last` with `vip` (the VIP moves once) and a `health_check` hook after each host; new
  `hooks/vrrp-health.yml` for keepalived pairs. `clusters:` entries in homelab.yaml can name these settings.
- VLAN names ([#34](https://github.com/mhaluska/homelab-manager-skill/issues/34)): optional `network.vlans` (id, name, cidr); `--vlan` accepts names, the drift report
  labels addresses with them and `issues.py` redacts them. RouterOS: steps, no automatic collector.
- BMCs ([#32](https://github.com/mhaluska/homelab-manager-skill/issues/32)): `bmc` inventory group and read-only `playbooks/bmc-info.yml` (Redfish: health, power, PSUs,
  thermals, firmware → `discovery/bmc.json`); secret kind `user_password`. Redfish and IPMI power actions ask.
- UniFi ([#33](https://github.com/mhaluska/homelab-manager-skill/issues/33)): `unifi` group (raw SSH only) and read-only `playbooks/unifi-info.yml` (controller Integration
  API → `discovery/unifi.json`). Changes go through the controller; the guard asks for `set-inform`,
  `syswrapper.sh`, firmware upgrades and API writes. Marking controller-managed devices in drift: later.
- Existing repos: `init_repo.py --sync-managed --dry-run` lists the opt-in changes (new playbooks, CLAUDE.md
  language rule, `site.language`, `network.vlans`).

## 0.15.0 — 2026-11-17
- Full scan ([#29](https://github.com/mhaluska/homelab-manager-skill/issues/29)): `references/discovery.md` describes a full scan of a range — ping, services,
  `os --only-live` (its own yes), Proxmox guest mapping and a read-only `ssh_probe.py` — summarised per host as
  managed, candidate (with OS group), auth failed, no POSIX shell or no SSH. When the user only says "scan",
  Claude asks once: network only or full. Onboarding stays a separate yes.
- Fix ([#28](https://github.com/mhaluska/homelab-manager-skill/issues/28)): `nmap_scan.py` no longer lets a borrowed OS fingerprint override what the host says.
  An OS named in a service banner (`OpenSSH … Debian`) or nmap's `ostype` (now stored per port) counts like an
  OS match; an appliance OS guess (RouterOS…) is ignored when a banner names the OS and nothing else on the
  host shows an appliance. On routed `os` scans, hosts whose OS guess list is identical to another host's
  (the gateway answering for them) get `os_suspect` in `network.json`, and those guesses weigh little.
- Fix ([#30](https://github.com/mhaluska/homelab-manager-skill/issues/30)): `issues.py report` no longer redacts nmap OS guesses, port banners and ssh_probe's OS
  and product as host names; reverse-DNS names from `network.json` (`hostnames`) are now redacted.

## 0.14.0 — 2026-11-17
- Opt-in `git.auto_push` ([#27](https://github.com/mhaluska/homelab-manager-skill/issues/27)): when true, every
  verified commit of the operating loop is pushed to the remote (never forced) and the branch checked not to be
  ahead; a failed push is reported. Setup asks for it when the repo has a remote; existing repos are offered it
  by the upgrade advisor. `check_env.py` reports commits not pushed to the upstream (a failure with auto_push)
  and commits on the upstream missing locally.
- Probe discovered hosts over SSH ([#25](https://github.com/mhaluska/homelab-manager-skill/issues/25)): new
  read-only `ssh_probe.py [targets] [--user U] [--draft] [--include-managed]` logs in to the hosts
  `discovery/network.json` knows with SSH open (or a given address; targets must be authorized) and reads
  hostname, OS, product (Proxmox, OPNsense, pfSense, TrueNAS), virtualisation and every Python it finds. It
  runs what Ansible's `raw` would, over plain `ssh -T` with agent keys only, a hard timeout per host, a
  throwaway known_hosts (nothing added to `~/.ssh/known_hosts`) and the probe on stdin to `sh -s`, so csh
  root shells work. It shows the Python the installed ansible-core can use (and the `ansible_python_interpreter`
  to set when the default `python3` is too old, e.g. EL8), suggests an OS group (`el8`, `debian`,
  `proxmox_nodes`, `appliances` …), merges the result into `network.json` and `--draft` prints an inventory
  draft. `device_type_guess` now also uses what the host reported. The guard checks its targets against
  `authorized_ranges` like `nmap_scan.py`'s.
- MikroTik RouterOS audit ([#26](https://github.com/mhaluska/homelab-manager-skill/issues/26)): new read-only
  `routeros_audit.py <hosts> [--group G] [--user U]` inspects routers, CRS switches and CHR over SSH: identity,
  resource, RouterBOOT, package update status, licence, interfaces, addresses, bridges/VLANs, IP services and
  users. It runs only `print` commands, one `ssh -T` each (no pty, which is what makes Ansible's `raw` hang on
  RouterOS) with a hard timeout, skips `/system routerboard` on CHR and carries on when one command fails.
  Findings: plain-text telnet/ftp/www/api enabled, RouterBOOT behind RouterOS, a known RouterOS update, low
  free flash, the default `admin` user, CHR licence level and a renewal within 30 days, and version drift
  across devices. Writes `discovery/routeros.json` and prints a Markdown report.

## 0.13.0 — 2026-11-17
- Fix ([#24](https://github.com/mhaluska/homelab-manager-skill/issues/24)): `issues.py add` with the key of an
  open entry now replaces its title, kind and body (the old title was kept) and says what changed; an `add`
  without a body keeps the recorded details and only refreshes Environment.
- Fix ([#21](https://github.com/mhaluska/homelab-manager-skill/issues/21)): `nmap_scan.py --profile os` no longer
  downgrades a `hypervisor` guess to `linux`. A product name that identifies the box (Proxmox, TrueNAS, iDRAC…)
  wins over generic Linux evidence, and `device_type_guess` is recomputed from everything known about the host,
  so a later scan never loses what an earlier one found. Re-run a scan to re-guess existing hosts.
- Fix ([#22](https://github.com/mhaluska/homelab-manager-skill/issues/22)): `check-updates.yml -e target=<group>`
  no longer rewrites `discovery/updates.json` with only that group. Results are merged: hosts checked now
  replace their entry, the others keep theirs, each with its own `collected_at`; hosts gone from the inventory
  are dropped. Existing repos: the upgrade advisor offers the new final play of the (user-owned) playbook.
- Onboarding existing hosts ([#20](https://github.com/mhaluska/homelab-manager-skill/issues/20)): new read-only
  `proxmox_to_inventory.py [--vlan N] [--range CIDR] [--type vm|lxc] [--node N]` drafts inventory entries
  (`ansible_host`, `proxmox_vmid/node/kind`) for running Linux guests in `discovery/proxmox.json` and lists
  the ones it skipped (non-Linux ostype, stopped, no IP, already managed). Nothing is written to `hosts.yml`.
  `check_env.py` flags hosts in an EL8-named group (`el8`, `rocky8`, `centos_stream8` …) without
  `ansible_python_interpreter` when the installed ansible-core (2.17+) can no longer use EL8's Python 3.6.
  `references/ansible.md` has a new "Onboarding existing hosts" section: draft, probe OS and Python with
  `raw`, OS-based groups, target Python per ansible-core version and the EL8 fix (`python3.12` from AppStream).
- Proxmox node patching ([#23](https://github.com/mhaluska/homelab-manager-skill/issues/23)): new read-only
  `pve_node_plan.py <node> [--max-mem-pct 85] [--no-migrate]` decides per guest of the node: live/restart
  migration (running, shared storage only, no passthrough or local ISO), placed largest memory first on the
  node with the lowest relative memory use and never above the limit; HA node maintenance for HA-managed
  guests; clean shutdown and restore for the rest; stopped guests stay stopped. It shows autostart and
  storage per guest, refuses while the cluster isn't quorate or another node is offline, and writes
  `discovery/pve-patch-<node>.json`. `proxmox_inventory.py --details` now records passthrough devices,
  EFI/TPM/unused disks and the startup order it needs.
  New `ansible/playbooks/patch-proxmox-node.yml -e proxmox_patch_node=<host> [-e allow_reboot=true]` executes
  that plan after checking it against the live cluster (quorum, all nodes online, same guests running):
  upgrades packages while guests run, and only when a reboot is needed and allowed moves guests off
  (migrate, HA maintenance, clean shutdown in reverse startup order — if one fails the stopped ones are
  started again and nothing reboots), reboots, waits for quorum and Proxmox services, restores guests and
  migrates them back (`-e migrate_back=false` leaves them), then asserts every guest that ran runs again.
  It records the state before patching in `discovery/pve-patch-<node>-state.json`. Upgrade notes can now
  offer files a release added (`file_missing`); existing repos are offered the new playbook.
  `patch-linux.yml` refuses hosts with `patch_requires_approval: true` (new `group_vars/proxmox_nodes.yml`
  sets it for Proxmox nodes) unless they are named in `-e patch_approved=<host,…>`, so a broad target
  can't patch and reboot a hypervisor; the upgrade advisor offers the pre-task to existing repos.
  `references/patching.md` has a "Patch Proxmox nodes" procedure for both.

## 0.12.4 — 2026-11-17
- Fix ([#18](https://github.com/mhaluska/homelab-manager-skill/issues/18)): `nmap_scan.py --profile os` no longer
  ARP-sweeps through a local VM bridge whose router answers for every address. It scans from the interface
  `route get` gives for the targets (new `--interface/-e` overrides; targets on several interfaces must be
  scanned separately), adds `--disable-arp-ping` for targets behind a gateway, and refuses to merge a result
  where one MAC answered ARP for nearly every host (exit 5). Long scans print nmap's progress every 30 s.
  New `--only-live` scans only the hosts `network.json` already has inside the targets.
- Fix ([#19](https://github.com/mhaluska/homelab-manager-skill/issues/19)): the guard no longer reads the values
  of nmap options such as `--stats-every 30s`, `--min-hostgroup`, `--max-os-tries` or `--script-timeout` as
  scan targets, and `--script-timeout`/`--script-args` alone no longer count as running NSE scripts.

## 0.12.3 — 2026-11-17
- Discovery ([#17](https://github.com/mhaluska/homelab-manager-skill/issues/17)): `device_type_guess` recognises
  more management controllers from service banners (HP "Integrated Lights-Out", AMI MegaRAC, Lenovo XClarity,
  model numbers such as iDRAC9/iLO5) and uses factory-default reverse-DNS names (`uap-`, `usw-`, `udm-` … →
  `network`; `ilo-`, `idrac-`, `bmc-` … → `bmc`). The drift report marks BMCs among unmanaged devices.
  Re-run `nmap_scan.py --profile services` to re-guess existing hosts.

## 0.12.2 — 2026-11-17
- Fix ([#14](https://github.com/mhaluska/homelab-manager-skill/issues/14)): the optional guest-agent section of `docs/proxmox-tokens.md` granted `HomelabAgentAudit`
  on `/vms`. An ACL on a narrower path replaces the role inherited from `/`, so the read-only token lost
  `VM.Audit` and the inventory saw no guests. The section now says PVEAuditor already covers the guest agent
  on Proxmox VE 9, grants any extra role on `/` next to PVEAuditor, and shows how to undo the `/vms` grant.
  The upgrade advisor offers the section only when the inventory says agent IPs were not read, and flags
  docs that still have the `/vms` lines. `proxmox_inventory.py` warns when it sees no guests and names the
  ACL that hides them.
- Fix ([#15](https://github.com/mhaluska/homelab-manager-skill/issues/15)): `issues.py report` no longer redacts the word after "token:" (or "password:", …) in
  prose; with a colon only values that look like secrets are removed, and `Redacted:` counts the secrets.
  A closing quote after a redacted value is kept.
- Fix ([#16](https://github.com/mhaluska/homelab-manager-skill/issues/16)): `issues.py report <ID>` no longer moves the reported-through marker past other unsent
  entries. Each sent entry records `reported_at`, and an entry without a GitHub link is always offered, so
  ones the old behaviour skipped come back on the next `report`.
- Existing repos: if `docs/proxmox-tokens.md` has the `/vms` lines, `init_repo.py --sync-managed --dry-run`
  suggests replacing them and undoing the grant on Proxmox.

## 0.12.1 — 2026-11-17
- Fix ([#13](https://github.com/mhaluska/homelab-manager-skill/issues/13)): `issues.py fixed` missed an issue
  the installed release links when an older CHANGELOG section mentioned the same `#N` in prose (0.5.0's
  "fix GitHub issue #12" hid 0.12.0's fix of #12). Only real links count now (`[#N](…)`, `…/issues/N`), and
  any linking release newer than the entry's last-seen version marks it fixed, not just the oldest one.

## 0.12.0 — 2026-11-17
- Upgrade advisor ([#11](https://github.com/mhaluska/homelab-manager-skill/issues/11)): after a plugin upgrade
  `init_repo.py --sync-managed --dry-run` no longer answers "nothing to change" while a release has opt-in
  changes for the repo. Besides the one-time updates it applies itself, it lists **suggestions** (never
  applied by it): new homelab.yaml keys (`vmid_scheme`, with the scheme inferred from your existing VMIDs),
  template sections missing from your own docs (the guest-agent privilege in `docs/proxmox-tokens.md`),
  snapshots made by an older version to regenerate, and manual steps. They come from the machine-readable
  `assets/upgrade-notes.json`; `upgrade_notes.py [--all] [--json]` shows them alone. A real run records
  `upgrades.reviewed` in homelab.yaml so the same suggestions aren't offered again; new repos start reviewed.
  The session-start hook mentions pending suggestions too.
- Fixed skill issues ([#12](https://github.com/mhaluska/homelab-manager-skill/issues/12)): new
  `issues.py fixed [--apply] [--github]` finds reported entries whose GitHub issue the installed release's
  CHANGELOG links (newer than the version they were last seen with) and resolves them with `--apply`;
  `--github` also lists ones closed as completed but not in the installed release yet. `issues.py list`,
  `report --dry-run`, `--sync-managed` and the session-start hook point them out. Entries seen again now
  record the plugin version (`last_seen_version`), so a fix older than that isn't claimed.
- Existing repos: the next session offers the update; `upgrades.reviewed` is added to homelab.yaml on the
  first real `--sync-managed` run that shows suggestions.

## 0.11.0 — 2026-11-16
- Fix ([#9](https://github.com/mhaluska/homelab-manager-skill/issues/9)): the guard split commands on `|`, `;`
  and newlines even inside quotes and heredocs, so `grep -E "(tofu|nmap|yq)"` or an issue body mentioning nmap
  was refused as a scan with no targets. It now parses commands like the shell: quoted text, comments and
  heredoc bodies that are only data (`cat <<EOF > file`, `--body "$(cat <<'EOF' …)"`) are not commands.
  Heredocs a shell or interpreter runs (`bash <<EOF`, `cat <<EOF | sh`, `ssh host <<EOF`) are still checked,
  and now so are `bash -c '…'`, `eval …`, `ssh host '…'`, `$(…)`, backticks, subshells and `if`/`do` bodies.
  Redirections (`2>&1`, `> out.txt`) are no longer taken for nmap targets.
- Fix ([#8](https://github.com/mhaluska/homelab-manager-skill/issues/8)): the skill-problem hook blamed a bundled
  script for any Python traceback in the same command (e.g. an inline `python3 -c`). It now names a script only
  when the traceback runs through its file under `homelab-manager/scripts/`, and stays quiet otherwise.
- `issues.py report` redacts Proxmox identifiers ([#10](https://github.com/mhaluska/homelab-manager-skill/issues/10)):
  VMIDs, VLAN tags (any number after `VLAN`, `tag=`, `trunks=`, `vmbr0.`; known tags of 3+ digits anywhere),
  node, storage, pool and non-default bridge names from `discovery/proxmox.json`, as numbered placeholders
  (`<vmid-1>`, `<vlan-2>`, `<node-1>`) that stay the same across title, body and comments. The preview ends with
  a `Redacted: 2 VMIDs, 3 VLANs, …` line.
- Proxmox guests ↔ network discovery ([#7](https://github.com/mhaluska/homelab-manager-skill/issues/7)):
  `proxmox_inventory.py --details` reads the IPs running guests report (QEMU guest agent for VMs with
  `agent=1`, `/interfaces` for LXC). Without the agent privilege it records which one is missing
  (`VM.GuestAgent.Audit`, `VM.Monitor` on 8.x) instead of failing; `docs/proxmox-tokens.md` has an optional
  section granting it (existing repos: copy it from the plugin's template if you want VM IPs).
  `drift_report.py` has a new *Proxmox guests ↔ network* section matching scanned addresses to guests by
  config/agent IP, MAC and DNS name; matched guests no longer appear as unknown network devices.
- VMID conventions ([#6](https://github.com/mhaluska/homelab-manager-skill/issues/6)): optional `vmid_scheme`
  in homelab.yaml (e.g. `"{vlan}{octet:03d}"` → 1020015 for VLAN 1020, x.x.x.15) replaces `vmid_ranges` for VMs
  and LXC. `proxmox_inventory.py --next-vmid vms|lxc [--ip … --vlan …]` gives the ID for a new guest (scheme, or
  next free in range), checked against the snapshot and tfvars. The inventory summary warns when most existing
  VMIDs fall outside the ranges and suggests a scheme that explains them.

## 0.10.0 — 2026-11-16
- Fix ([#5](https://github.com/mhaluska/homelab-manager-skill/issues/5)): `docs/proxmox-tokens.md` granted
  the roles only to the privilege-separated tokens. A privsep token gets the intersection of its own and
  its user's rights, so both tokens had none (403 on every call). The template now grants each role to
  the user `homelab@pve` too and explains why. On a 403, `proxmox_inventory.py` reads the token's
  effective rights (`/access/permissions`) and prints the missing `pveum acl modify … --users …` command;
  a 401 now says the token or secret is wrong.
- Existing repos: `init_repo.py --sync-managed` adds the user ACL line above each token ACL line in
  `docs/proxmox-tokens.md` (keeping your paths and roles) and the explanation. Run the new lines on Proxmox.
- `check_env.py` checks the Proxmox certificate ([#4](https://github.com/mhaluska/homelab-manager-skill/issues/4)):
  Python uses OpenSSL's CA bundle, not the macOS keychain, so a private CA trusted in the keychain still
  failed with `CERTIFICATE_VERIFY_FAILED`. When the issuer is in the System or login keychain and
  verification passes with it, the check prints the `security find-certificate` export and the
  `config_set.py` command for `proxmox.ca_cert`; it also reports hostname mismatches. `proxmox.ca_cert`
  may now use `~` or a path relative to the repo root.

## 0.9.1 — 2026-11-16
- Fix ([#3](https://github.com/mhaluska/homelab-manager-skill/issues/3)): the `skill_issues.md` header
  refresh in `init_repo.py --sync-managed` dropped the `reported-through` marker, so `issues.py report`
  treated every open entry as never reported and could comment on GitHub issues a second time. The
  marker is now kept (it is only dropped for pre-0.6.0 files, where it belonged to the homelab's repo).
- Repos already synced with 0.9.0: `--sync-managed` restores the newest marker from the file's git
  history.

## 0.9.0 — 2026-11-16
- `skill_issues.md` now also collects **ideas to improve the skill**, as two new kinds: `improvement`
  (an existing script, flag, reference or template could work better) and `idea` (something missing).
  Claude notes one unasked when the work or the conversation shows it — a step done by hand that a
  script could do, a question or task no reference covers, an unsupported component or appliance, or
  the user's *"it would be nice if…"* / *"note an idea for the skill"* — written generically, never the
  site's own to-do list. Ideas have their own sections (Summary, Context, Proposal, optional Benefit;
  `issues.py template --kind idea`), are reported like problems (`[improvement]` / `[idea]` titles,
  `enhancement` label when the reporter may triage), and `issues.py list --ideas|--problems` filters them.
  This repository has a new *Idea for the skill* issue form.
- Existing repos: `init_repo.py --sync-managed` (offered by the session-start hook) refreshes the
  `skill_issues.md` header and updates the rule in CLAUDE.md and the row in README.md; entries are kept.

## 0.8.0 — 2026-11-16
- `ISSUES.md` is now **`skill_issues.md`**: the old name looked like the homelab repo's own issue list,
  but the file only holds problems with the homelab-manager skill. New repos get the new name.
- Existing repos: the session-start hook offers the one-time update, and `init_repo.py --sync-managed`
  renames the file (`git mv` when it is tracked, so its history follows), sets `issues.file`, and
  updates the mentions in the repo's CLAUDE.md and README.md. A custom `issues.file` is left alone.
  Until then `issues.py` keeps using the old `ISSUES.md`.

## 0.7.0 — 2026-11-16
- New `config_set.py` edits `homelab.yaml` without reflowing it ([#1](https://github.com/mhaluska/homelab-manager-skill/issues/1)): `yq -i` rewrote the whole file —
  blank lines and comment alignment were lost, and `authorized_ranges: [] # e.g. …` became a block list
  whose comment jumped to `gateway`. It changes only the lines of the keys it edits (`path=value`,
  `list+=item`, `list-=item`, `--delete`, `--dry-run`), keeps each inline comment on its key, and checks
  the result with yq before writing. Setup and `--sync-managed` use it too, so new repos keep the
  template's layout. Existing files that yq already reflowed stay as they are.
- Skill problems are logged when they happen, not only when you ask ([#2](https://github.com/mhaluska/homelab-manager-skill/issues/2)): SKILL.md makes it a rule to run
  `issues.py add` in the same turn whenever Claude works around the skill; a new PostToolUse hook
  (`hooks/skill_problem.py`) reminds Claude when a bundled script crashes or fails; a guard denial says
  how to note a false alarm.
- Guard: asks before adding a range to `network.authorized_ranges` (`config_set.py` or `yq -i`), as the
  approval list already required.

## 0.6.0 — 2026-11-16
- `ISSUES.md` now tracks problems with **the skill itself** — a script that crashed or gave wrong
  results, the guard blocking something legitimate (or letting something dangerous through), a template
  that doesn't validate, wrong or missing instructions, setup trouble. *"Report skill issues"* sends
  them to this plugin's GitHub repository (`issues.py report`): it comments on an existing matching
  issue instead of duplicating, never creates labels, and redacts IP and MAC addresses, the site
  domain, host and guest names, the user name, home path and secrets first. `--dry-run` shows the
  exact text; the guard asks before anything is sent. Each entry gets an Environment section (plugin,
  macOS and tool versions, components). `issues.report: false` keeps everything local.
- Homelab problems (drift, audit findings, failed runs) are no longer tracked in a file: they are
  reported in chat and in `discovery/drift.md` / `docs/security-audit-<date>.md`.
- The homelab repo no longer gets a GitHub issue form; this repository has a *Problem with the skill* form.
- Existing repos: the session-start hook says when a repo needs a one-time update, and
  `init_repo.py --sync-managed` applies it after you agree — old ISSUES.md entries move to
  `docs/issues-archive.md`, the `issues:` block in homelab.yaml, the ISSUES.md rule in CLAUDE.md and
  README.md are updated, and the old plugin-managed issue form is removed (unless you edited it).
- Setup no longer asks about issue tracking.

## 0.5.2 — 2026-11-16
- Setup asks about components in two multi-select questions (core: Proxmox, Packer templates, Ansible,
  discovery; extras: Windows, appliances, Kubernetes), one checkbox per component — no more merged options
  that needed the free-text "Other" field.

## 0.5.1 — 2026-11-16
- Fix: when `.claude/settings.json` already existed in the homelab repo (e.g. the plugin was installed with
  project scope before setup), `init_repo.py` skipped it and the template's safety rules (never read private
  keys or state, ask before `tofu apply`/`packer build`) were lost. They are now merged in; existing rules stay.
- README: which install scope to choose (local recommended; user scope applies the safety hook everywhere).

## 0.5.0 — 2026-11-16
- Moved to GitHub: public repository `mhaluska/homelab-manager-skill`, install over HTTPS
  (`/plugin marketplace add mhaluska/homelab-manager-skill`).
- Issues go to GitHub with `gh`: `issues.py open` / `report` create issues,
  comment on matching ones, and create missing `severity:*` / `area:*` labels. `check_env.py` checks `gh auth status`.
- Guard: asks before `gh issue` writes, label/release/repo/secret changes and GitHub API writes; denies
  printing the `gh` token (`gh auth token`, `--show-token`).
- OpenTofu state: **local** state file on the Mac outside the repository (default)
  or any **S3-compatible** bucket (MinIO, Garage, AWS) with lockfile locking. New `tofu_init.py` runs
  `tofu init` with the backend from homelab.yaml; new secret kind `s3_credentials`.
- Releases: pushing a `vX.Y.Z` tag publishes a GitHub release with that version's CHANGELOG section.
- Template pre-commit hook also blocks GitHub tokens and AWS access keys.
- Issue template: every ISSUES.md entry and GitHub issue has Summary, Affected, Evidence, Impact,
  Proposed fix and Verify (`issues.py template`; missing sections are marked unknown), so a later session
  can fix it from the evidence. The homelab repo gets a matching GitHub issue form, kept current with
  `init_repo.py --sync-managed`. `issues.py pull <n>` imports a GitHub issue (owner/collaborators only
  unless `--any-author`) so "fix GitHub issue #12" works.
- License: MIT.

## 0.4.0 — 2026-11-16
- Update check: a SessionStart hook compares the installed version with the highest `vX.Y.Z` tag on
  the plugin's Git remote, at most once a day (cached in `~/.cache/homelab-manager/`, failed checks
  retried after 6 h), and tells the user when a newer release exists. `update_check.py --force` checks now.
- Cheaper subagents: `homelab-runner` (latest Haiku) for exactly specified commands and scripts,
  `homelab-analyst` (latest Sonnet) for delegated work that needs judgement. SKILL.md §10 says when to
  use which; subagents never approve anything.

## 0.3.0 — 2026-11-16
- `issues.py report`: sends issues added or changed since the last report to the issue tracker. For each it
  first looks for the same or a similar existing issue (same key, already linked, similar title; open or closed)
  and comments on it instead of creating a duplicate; otherwise creates one. `--dry-run` shows the
  plan; `--match`/`--new` override. On success a `reported-through` timestamp marker is written to
  ISSUES.md so old issues aren't reported again; failures leave the marker for a retry.
- Guard asks before `issues.py report` (except `--dry-run`).

## 0.2.0 — 2026-11-16
- Interactive setup: the skill asks which parts the homelab uses (Proxmox/OpenTofu, Packer templates, Ansible,
  discovery, Windows, appliances, Kubernetes), state backend and issue tracking, then scaffolds only those.
  `init_repo.py --components … / --add-components …`; choices recorded under `components:` in homelab.yaml.
- ISSUES.md: problems found (drift, audits, failed runs, config bugs) are recorded via `issues.py`
  (dedupe keys, severities, sanitised text) and can be opened in the issue tracker after the user agrees.
- Guard: asks before creating/closing tracker issues, API writes and `issues.py open`; denies printing the CLI token.
- check_env.py reports the issue-tracker CLI and its login.
- Patching: `patch_exclude` (set per group, e.g. kubelet/kubeadm/kubectl on k8s nodes) — dnf exclude / apt hold.
  Hook paths resolved with `path_join` (fixes an ansible-lint crash).
- Drift report: falls back to the `tofu` tag when state is unreachable; new Backups section (backup storage,
  vzdump jobs covering every guest). proxmox_inventory.py collects backup jobs (read-only).
- Report only what actually ran; skipped or assumed steps are labelled as such.

## 0.1.1 — 2026-11-16
- Fix: template pre-commit hook flagged its own source as a secret, so the first commit of a new repo failed.
- Fix: cluster hooks (k8s drain/uncordon) now run without sudo (`include_tasks … apply: become: false`);
  hook paths are relative to `ansible/` as written in homelab.yaml. Example k8s hooks added to the template.
- Add `kubernetes.core` to Ansible requirements; `patch-linux.yml --syntax-check` works without `-e target`.
- Scanning an authorized range the user asked for no longer needs a second confirmation.

## 0.1.0 — 2026-11-16
- Initial skill `homelab-manager`: orchestration workflow, approval rules, routing to 8 domain references.
- Read-only discovery: `proxmox_inventory.py`, scope-checked `nmap_scan.py`, `drift_report.py`.
- `check_env.py` with keychain self-test; `with_secrets.py` keychain → env with output redaction.
- `init_repo.py` + repository template: homelab.yaml, OpenTofu modules (VM, LXC, cloud-image base; bpg/proxmox ≥ 0.122),
  remote OpenTofu state backend, Packer proxmox-clone template build (Rocky/Debian/Ubuntu), Ansible inventory,
  check-updates and rolling patch playbooks, secret-blocking pre-commit hook.
- `hooks/guard.py` PreToolUse safety hook with unit tests.
