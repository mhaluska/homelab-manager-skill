# Windows hosts and appliances

## Windows

- Connection: OpenSSH Server on Windows + key from the Mac's agent (`group_vars/windows.yml`:
  `ansible_connection: ssh`, `ansible_shell_type: powershell`). No WinRM passwords in Git.
  If a host only has WinRM, store its credentials in the keychain and run via `with_secrets.py`.
- Modules: `ansible.windows.*`, `community.windows.*` (`win_ping`, `win_feature`, `win_service`,
  `win_package`, `win_regedit`). Updates (`win_updates`): patching.md "Windows".
- Proxmox Windows VMs: VirtIO drivers + QEMU guest agent; cloud-init → `cloudbase-init` (a
  Windows template build is a separate Packer `proxmox-iso` flow; add it when first needed).
  Its tfvars entry has `ansible_groups = ["windows"]` (`tofu_import_plan.py` sets it for an imported `win*` VM), so
  the generated inventory puts it into `windows` and the Linux playbooks (`:!windows`) leave it alone.
- Reboots: `ansible.windows.win_reboot` — approval item, the guard asks.

## Appliances (NAS, firewall, switches, BMC/IPMI, printers, IoT)

Default stance: **inventory and read-only checks**.
- Discovery finds them (`device_type_guess`: nas, firewall, network, bmc, printer, iot).
  Add the ones the user cares about to `appliances` in `hosts.yml` with `appliance_type`,
  `vendor`, and how to reach them (`ansible_network_os` / API URL).
- OVERVIEW.md's Model column: the host var `hm_model` (e.g. `hm_model: JetKVM`), else the audit, controller,
  BMC, QNAP, Synology or TrueNAS data, else what `ssh_probe.py <inventory name>` read (product or OS, else hostname, kernel,
  arch), else the Proxmox guest it runs as (a RouterOS CHR: `CHR (VM <vmid> on <node>)`). An nmap OS guess is never
  a model: it is shown in State as "nmap guess". Set `hm_model` when nothing else names the device.
- Read-only checks that are fine: reachability, firmware version via API/SNMP/SSH `show`
  commands, certificate expiry, open ports.
- Configuration changes only with a vendor collection the user has agreed on
  (e.g. `community.routeros`, `fortinet.fortios`, `community.general.opnsense*`), `--check`
  first, approval always — a bad firewall or switch push can cut off the Mac itself.
- BMC/IPMI: power actions are reboots → approval. Never change BMC users/network.
- NAS hosting LXD/Incus containers: `lxd_snapshots: true` in its host vars (the user's yes) is the one
  exception — it allows instance snapshots with `lxd_snapshot.py` (references/patching.md), nothing else.

### A device that doesn't answer

When `synology_api.py`, `truenas_api.py`, `opnsense_api.py` or `routeros_audit.py` can't read a device, its record
in the discovery file keeps the last good data and findings, `collected_at` and `audited_at` included, and gets
`last_error`, `last_attempt_at` and `stale_since` (the first failed run; later ones keep it). `not-inspected` (high)
goes next to the last findings, so one failed run never hides what the last audit found, and `recompute`
(`--recompute`) keeps them. The report, `security_audit.py` and OVERVIEW.md say "not reachable since <date>;
findings as of <last audit>"; a device never read before shows "not read". The next good read clears all of it.

## QNAP NAS (QTS, QuTS hero)

Add the NAS to the `qnap` group (child of `appliances`, `group_vars/qnap.yml`) with `ansible_host` and an
administrator as `ansible_user` (SSH must be enabled in QTS; Container Station needs an administrator).
QTS has no Python Ansible can use and its tools are off the default PATH: only `ansible.builtin.raw`, no facts.
Never configure QTS from Ansible or over SSH: its UI owns the configuration.
- Containers: `ansible-playbook ansible/playbooks/qnap-containers.yml` (read-only) finds Container Station under
  `/share/*/.qpkg/container-station` (`qnap_container_station` when it is elsewhere) and lists its LXD
  instances and Docker containers into `discovery/qnap-containers.json`, the layout of `containers.json`
  (references/discovery.md, Containers). The drift report lists those addresses as containers.
- Updates: `check-updates.yml` (read-only) also covers the `qnap` group (`-e qnap_target=<host>`): the installed
  firmware (`firmware`: version, build, model, `last_check` — when QTS last looked for a new one) and every
  installed app (`apps`) with `available` when App Center's catalogue, as QTS last cached it (`app_catalogue`,
  gone after a reboot until App Center refreshes it), has a newer version for this platform; `pending` counts
  those. The available firmware version is only in the QTS UI (QNAP's public feed is outdated): report the
  installed one with `last_check`. Updating stays in the QTS UI, or needs the user's yes.
- An LXD container running an ordinary Linux is still managed as a host of its own (its OS group, for patching)
  with `lxd_host: <the NAS>`; snapshots: references/patching.md "LXD/Incus instances".

## Synology NAS (DSM)

`synology_api.py` reads DSM 7 through its Web API (HTTPS) from this Mac; nothing goes through SSH and nothing is
changed. Add the NAS to the `synology` group (child of `appliances`, `group_vars/synology.yml`) under a host name
such as `nas1` or `synology-nas`, not `synology`: a host named like its group makes Ansible warn on every run
(`check_env.py` flags it). Host or group vars: `synology_port` (5001), `synology_cert_sha256`, `synology_ca_cert`,
`synology_secret_env` (SYNOLOGY), `synology_audit_accept`.

**TLS.** Always verified; there is no switch to turn that off. Three ways, in this order:
- The certificate DSM already has (usual): DSM 7.4 can't create a self-signed certificate any more (Certificate >
  Add offers only import and Let's Encrypt), and its default certificate names only `synology`. Pin it instead: set
  `synology_cert_sha256` (host var) to its SHA-256 fingerprint; then only that certificate is trusted, checked before
  the password is sent, and `ansible_host` can be the NAS's address. Read it with
  `echo | openssl s_client -connect <nas>:5001 2>/dev/null | openssl x509 -noout -fingerprint -sha256 -subject -enddate`
  and have the user confirm the subject and expiry match the certificate in DSM (Control Panel > Security >
  Certificate). A renewed or replaced certificate stops the script until the user checks it and updates the pin.
- A certificate from the user's own CA (`references/security.md`, "Your own CA"): `synology_ca_cert: ca/<nas>.pem`
  and an `ansible_host` the certificate lists. In DSM, import it and put it in use with *Action > Replace
  certificate* on the old one (it keeps the old one's services; the Settings dialog may not take the change). An
  *Export certificate* ZIP holds `cert.pem`, `privkey.pem`, `syno-ca-cert.pem` and `syno-ca-privkey.pem`: only
  `syno-ca-cert.pem` belongs in the repo, as `ca/<nas>.pem` (committed: `*.pem` elsewhere is ignored by Git, and the
  script warns); delete the rest from the Mac.
- A publicly trusted certificate (Let's Encrypt for a public name): neither var.

**The account.** DSM has no read-only administrator role, and most settings are readable only by an administrator.
Ask the user to create a dedicated administrator account used only by the script (e.g. `hm-audit`, a long random
password, no 2-step verification: the script can't answer it; exempt it if DSM enforces 2-step verification), and to
store `user:password` in the keychain (`homelab/synology`); map it with
`config_set.py 'secrets.synology={service: homelab/synology, kind: user_password, env: SYNOLOGY}'`. A NAS with an
account of its own: a secret of its own (`env: SYNOLOGY_NAS2`) and `synology_secret_env: SYNOLOGY_NAS2` in its host
vars; run with both secrets. The DSM firewall can limit the DSM ports to the management network. The script's own
account is left out of the 2-step verification finding. A wrong password counts toward DSM's auto block: after a
failed login, check the secret before trying again.

```bash
with_secrets.py synology -- python3 $HM/scripts/synology_api.py info [nas1]     # -> discovery/synology.json
with_secrets.py synology -- python3 $HM/scripts/synology_api.py audit           # findings, Markdown report
python3 $HM/scripts/synology_api.py recompute                                   # after a synology_audit_accept change
with_secrets.py synology -- python3 $HM/scripts/synology_api.py get nas1 SYNO.Core.Terminal get
```
It signs in with `SYNO.API.Auth` (a POST: the password never in a URL), signs out at the end and calls only the
(API, method) pairs of its allowlist (`READ`: `get`, `list`, `load`, `load_info`, `getinfo`, `info`, and
`SYNO.Core.Upgrade.Server check`, which asks Synology's update server as DSM's own update page does); every other call
is refused before it is sent. An API the NAS lacks (a package not installed) or refuses is listed as "not read", never
as healthy, and so is an answer that lacks what a check needs: DSM 7.4's user list has no groups or 2-step
verification (the administrators then come from `SYNO.Core.Group.Member`, trusted only when they include the script's
own account), and a pool without a last scrub date (tried again with `SYNO.Storage.CGI.Scrubbing`).
- `info`: model, DSM version and the offered update, storage pools, volumes and disks (status, SMART), installed
  packages, and Container Manager's containers (image, state, addresses, ports, Compose project) into
  `discovery/synology-containers.json` (the layout of containers.json: the drift report and OVERVIEW.md list them).
- `audit`: the same plus security and backup settings, with findings. Each ends with its key: `dsm-update-<version>`,
  `disk-smart-<disk>`, `disk-status-<disk>`, `disk-wear-<disk>`, `pool-status-<pool>`, `volume-status-<vol>`,
  `volume-full-<vol>` (90 %), `scrub-overdue-<pool>` (35 days; else "not read"), `telnet-enabled` (high),
  `ssh-enabled`, `firewall-off`, `autoblock-off`, `https-redirect-off`, `hsts-off`, `quickconnect-enabled`,
  `router-port-forwarding`, `ddns-enabled`, `reverse-proxy`, `default-admin-enabled`, `guest-enabled`,
  `admin-no-2fa-<user>`, `password-policy-weak`, `cert-expired-<cert>`, `cert-expiring-<cert>` (`--warn-days`, 30),
  `backup-none` (no Hyper Backup or Active Backup task), `backup-failed-<task>`, `backup-stale-<task>` (no success for
  7 days), `backup-never-<task>`, `snapshot-replication-missing` (the package, instead of one finding per shared
  folder), `snapshots-none-<share>`, `snapshots-stale-<share>` (7 days), and
  `not-inspected` when the NAS could not be read (next to the findings of its last good audit, which stay; see
  "A device that doesn't answer" above). `security_audit.py` lists them in their own section and OVERVIEW.md counts
  them on the NAS's row.
- When the user keeps a finding (another backup tool, SSH needed): record the decision in `docs/decisions.md` and the
  key in the host var `synology_audit_accept: [ssh-enabled]` (patterns such as `snapshots-none-*` accept low and
  medium findings only), then `recompute`. Keys that match no finding any more are listed as stale.
- `get <nas> <API> <method> [--param KEY=VALUE]`: one allowlisted read, raw, secret-like values masked (not in
  `SYNO.API.Info query`: names, paths and versions only): to see what a DSM version answers when a section reads as empty or "not read" (send the redacted output with a skill issue).
Fixing a finding is a change in the DSM UI (or the user's yes for anything else): turning off SSH, QuickConnect or a
port forward can cut off whoever uses it, and a DSM update may reboot the NAS — ask first. `password-policy-weak`:
when DSM then offers to make every user change their password, decline (it would expire the script's account too);
the "no settings were changed" message after that is wrong, the rules are saved. `hsts-off`: only when every device
that opens DSM in a browser trusts its certificate (HSTS leaves no click-through); not listed for a pinned
certificate. Never configure DSM over SSH: its UI owns the configuration.

## TrueNAS

`truenas_api.py` reads TrueNAS Community Edition / SCALE 25.04 and 25.10 through its JSON-RPC 2.0 API (a WebSocket on
`wss://<nas>/api/current`) from this Mac; nothing goes through SSH and the audit changes nothing. Older releases (24.x)
have no `/api/current`: the script says so. Add the NAS to the `truenas` group (child of `appliances`,
`group_vars/truenas.yml`) under a host name such as `nas1`, not `truenas` (Ansible warns about a host named like its
group). Host or group vars: `truenas_port` (443), `truenas_cert_sha256`, `truenas_ca_cert`,
`truenas_secret_env` (TRUENAS), `truenas_snapshot_secret_env` (TRUENAS_SNAPSHOT), `truenas_audit_accept`.

**TLS.** Always verified; there is no switch to turn that off, and TrueNAS revokes an API key that was ever sent
over plain HTTP. TrueNAS's default web certificate names only `localhost`, so an address can't match it: set
`truenas_cert_sha256` (host var) to its SHA-256 fingerprint and only that certificate is trusted. Read it in the web
UI (Credentials > Certificates > the UI certificate) or with
`echo | openssl s_client -connect <nas>:443 2>/dev/null | openssl x509 -noout -fingerprint -sha256` and have the
user confirm it matches the UI. A certificate from the user's CA instead: `truenas_ca_cert` (a path in the repo such
as `ca/truenas.pem`) and an `ansible_host` the certificate lists. A changed certificate stops the script until the
user checks it and updates the pin.

**The key.** Ask the user to create a dedicated user (e.g. `hm-audit`, Credentials > Users: password login off,
no shell, the **read-only administrator** role) and an API key for it (the user menu > API Keys). Map it with
`config_set.py 'secrets.truenas={service: homelab/truenas, kind: env, env: TRUENAS_API_KEY}'`; the user then stores
the key in their own terminal with `check_env.py --store truenas`. With that role the
API refuses every change even if the script had a bug. The role still reads secrets (the SSH host private keys in
`ssh.config`, certificate private keys, cloud credentials): the key is a secret like any other, the script keeps only
the fields it judges, and `get` masks `*_key`, `privatekey`, `attributes` and other secret-looking values. A NAS
with a key of its own: a secret with `env: TRUENAS_NAS2_API_KEY` and `truenas_secret_env: TRUENAS_NAS2` in its host
vars; run with both secrets. A key bound to a full administrator works but is a finding (`audit-key-full-admin`).

```bash
with_secrets.py truenas -- python3 $HM/scripts/truenas_api.py info [nas1]     # -> discovery/truenas.json
with_secrets.py truenas -- python3 $HM/scripts/truenas_api.py audit           # findings, Markdown report
python3 $HM/scripts/truenas_api.py recompute                                  # after a truenas_audit_accept change
with_secrets.py truenas -- python3 $HM/scripts/truenas_api.py get nas1 pool.query --params '[[["name","=","tank"]]]'
```
It signs in with `auth.login_with_api_key`, signs out at the end and sends only the exact method names of its
allowlist (`READ`: `*.query`, `*.config`, `system.info`, `update.status` or on 25.04 `update.check_available`, which
asks the update server as the UI does, `boot.get_state`, `disk.temperatures`, `alert.list`…); every other call is
refused before it is sent. A method this version lacks or the key's role refuses is listed as "not read", never as
healthy; 25.10 has no SMART test API, so `disk-smart-*` and `smart-tests-none` are checked on 25.04 only and disk health
comes from the pool error counters and TrueNAS's own alerts there.
- `info`: model, version and train, the offered update, pools (status, layout, use, last scrub, per-disk error
  counters), disks (model, bus, temperature; serials stay in the JSON, never in reports), the boot pool and its
  devices, datasets, SMB/NFS shares (guest access, Time Machine) and apps; the apps' containers go into
  `discovery/truenas-containers.json` (the layout of containers.json: the drift report and OVERVIEW.md list them).
- `audit`: the same plus SMART (25.04), snapshot, replication, cloud sync, TrueCloud backup and rsync tasks, open
  alerts, services, SSH, FTP, the web UI, 2FA, users and certificates, with findings. Each ends with its key:
  `update-<version>`, `app-updates`, `pool-status-<pool>`, `pool-full-<pool>` (80 % low, 90 % medium),
  `disk-errors-<disk>` and `disk-status-<disk>` (high), `disk-smart-<disk>`, `smart-tests-none`, `scrub-overdue-<pool>`
  (35 days, or no scrub task and none on record), `boot-pool-status`, `boot-on-usb`, `snapshots-none-<dataset>` (a
  dataset holding 1 MiB or more of its own that no enabled periodic snapshot task covers; a recursive task covers its
  children unless excluded; system and app datasets are left out), `backup-none` (no enabled replication, cloud sync,
  TrueCloud backup or rsync push task), `task-failed-<kind>-<task>`, `alerts-critical` (critical and error alerts,
  high), `alerts-warning`, `ssh-enabled`, `ssh-password-auth`, `ftp-enabled`, `ui-http-allowed`, `root-login-enabled`,
  `2fa-off` (2FA off globally while administrators sign in with passwords) or `admin-no-2fa-<user>`,
  `smb-guest-<share>`, `nfs-open-<path>`, `cert-expired-<cert>`, `cert-expiring-<cert>` (`--warn-days`, 30),
  `audit-key-full-admin`, and `not-inspected` when the NAS could not be read (next to the findings of its last good
  audit; "A device that doesn't answer" above). `security_audit.py` lists them in their own section and OVERVIEW.md
  counts them on the NAS's row.
- When the user keeps a finding: record the decision in `docs/decisions.md` and the key in the host var
  `truenas_audit_accept: [ssh-enabled]` (patterns such as `snapshots-none-*` accept low and medium findings only),
  then `recompute`. Keys that match no finding any more are listed as stale.
- `get <nas> <method> [--params JSON]`: one allowlisted read, raw, secret-like values masked: to see what a TrueNAS
  version answers when a section reads as empty or "not read" (send the redacted output with a skill issue).
- `snapshot <nas> (--app APP | --dataset DS)…`: ZFS snapshots before an app or system update (references/patching.md
  "Appliances").
Fixing a finding is a change in the TrueNAS UI (or the user's yes for anything else): turning off SSH or a share can
cut off whoever uses it, and a TrueNAS update reboots the NAS and restarts its apps — ask first. Never configure
TrueNAS over SSH or `midclt`: its middleware owns the configuration.

## BMCs (HPE iLO, Dell iDRAC, Supermicro, Lenovo XCC) over Redfish

Read-only health and firmware from this Mac over HTTPS; no ipmitool, no SSH into the BMC.
1. Confirm Redfish: `curl -sk https://<bmc>/redfish/v1/` answers without a login (RedfishVersion, Vendor).
   iLO 4 (fw 2.x+), iDRAC 8+, Supermicro X10+ and XCC support it; older ones: IPMI only (read with
   `ipmitool … sdr list`/`fru`, power commands need approval).
2. Ask the user for a **read-only BMC account** (iLO "Login" privilege only, iDRAC "Read Only", Supermicro
   "User"); the user stores `user:password` in the keychain (`homelab/bmc`) and you map it in homelab.yaml:
   `config_set.py 'secrets.bmc={service: homelab/bmc, kind: user_password, env: BMC}'`. A BMC with its own
   account gets a secret of its own (`secrets.bmc-ilo`, `env: BMC_ILO`) and `bmc_secret_env: BMC_ILO` in its
   host vars; run with every secret needed (`with_secrets.py bmc bmc-ilo -- …`).
3. Add the BMCs to the `bmc` group (child of `appliances`) in hosts.yml, `ansible_host` = address. OVERVIEW.md
   lists them as server hardware next to their server: name a BMC `bmc-<host>`, `<host>-bmc` or `<host>-ipmi`,
   or set the host var `bmc_of: <host>` (the Proxmox node or inventory host it manages).
4. `with_secrets.py bmc -- ansible-playbook ansible/playbooks/bmc-info.yml` → `discovery/bmc.json` (model, power
   state, health, BIOS and BMC firmware, CPUs/RAM, power draw, hottest sensor, PSUs, components not OK).
   Self-signed certificates are accepted (`bmc_validate_certs: false` in group_vars/bmc.yml); set true once
   the CA is trusted. The playbook reads one Redfish category at a time: a category the BMC refuses (iLO 4
   has no UpdateService, Supermicro wants a licence for it) lands in the BMC's `errors` and the rest still
   counts; unreadable chassis data falls back to reading Thermal/Power directly. Keep these when editing it.
   A health that is not OK comes with `health_causes`: `chassis_intrusion` (the chassis intrusion sensor tripped,
   from Redfish PhysicalSecurity; it stays tripped until re-armed in the BMC UI) and each component not OK. When
   the user accepts a known, harmless cause, set the host var `bmc_health_accept: [chassis_intrusion]` (an entry
   matches a cause or part of it): OVERVIEW.md shows the health as accepted and counts no warning, a new cause
   still warns. Only on the user's word; note the decision in docs/decisions.md.
5. Report health problems and outdated firmware; firmware updates and power actions
   (`community.general.redfish_command`, `ipmitool power`) are approval items (the guard asks).
Keep BMCs on a management network: the drift report flags BMCs found elsewhere.

## Controller-managed devices (UniFi APs and switches)

The UniFi Network controller owns their configuration: anything changed on the device itself is overwritten
on the next provision, so never configure them over SSH or with Ansible modules. Read-only status only:
1. Controller, `unifi_auth` in `group_vars/unifi.yml` (with no hosts in the `unifi` group pass these as `-e`):
   - `api_key` (default): the user creates an API key (Network → Settings → Control Plane → Integrations),
     stores it in the keychain (`homelab/unifi-api`), and you map it:
     `config_set.py 'secrets.unifi-api={service: homelab/unifi-api, kind: env, env: UNIFI_API_KEY}'`.
     Set `unifi_api_url` (UniFi OS consoles: `https://<host>/proxy/network/integration/v1`).
   - `login`: not every controller offers API keys (a self-hosted UniFi Network application often has no
     Integrations page). The user creates a local admin with the View Only role and stores `user:password` in the
     keychain (`homelab/unifi`); map it with
     `config_set.py 'secrets.unifi={service: homelab/unifi, kind: user_password, env: UNIFI}'` and set
     `unifi_controller_url` (`https://<host>:8443`). The playbook uses the classic API, logs out at the end and
     keeps only the device fields the Integration API reports (no device keys).
2. Devices (optional): add them to the `unifi` group (child of `appliances`) with the SSH user from the
   controller's device authentication settings. Only `ansible.builtin.raw` works (no Python on the device).
3. `with_secrets.py unifi-api -- ansible-playbook ansible/playbooks/unifi-info.yml` (`login`: `with_secrets.py unifi --`)
   → `discovery/unifi.json` (controller version, sites, devices with model, firmware, state, IP) and each SSH
   device's status.
4. Changes (adoption, `set-inform`, firmware upgrades, factory reset, port or WLAN settings) go through the
   controller — its UI by the user, or its API after the user's yes (the guard asks).
Other controller-managed gear (Omada, Aruba Instant On, Meraki) follows the same rule: read from the
controller, change only through it.

## MikroTik RouterOS (routers, CRS switches, CHR)

Identify and audit, read-only:
```bash
python3 $HM/scripts/routeros_audit.py 10.0.10.1 10.0.10.2 [--user audit]
python3 $HM/scripts/routeros_audit.py --group routeros     # hosts, users and ports from the inventory
python3 $HM/scripts/routeros_audit.py --group routeros --leases-only --vlan IoT   # MACs and names for one VLAN
```
A host of the managed inventory given by name or address also takes its user, port and site from there.
It prints a Markdown report (`security_audit.py` lists the routers' findings in the site's security audit
report) and keeps the data in `discovery/routeros.json`, including the NAT rules (OVERVIEW.md lists the port
forwards). Fixing a
finding is a change: a RouterBOOT or RouterOS upgrade needs a reboot (approval), disabling a service can cut off
whoever uses it — ask first.
Use a dedicated user in group `read` for audits. Free flash is judged by device class: on 16 MiB flash (hAP, small
CRS) a few MiB free is normal on RouterOS 7, so only less than `routeros_audit.min_free_flash` (homelab.yaml, default
`512KiB`) is an `info` — such a device may need extra packages removed before an upgrade; on larger flash under 10 %
or 5 MiB is `low`. `--recompute` applies changed rules or thresholds to `discovery/routeros.json` without
connecting. A router that doesn't answer keeps its last record and findings, with `not-inspected` next to them
("A device that doesn't answer" above). `--leases` also reads DHCP leases and ARP and proposes names for
unknown scanned addresses (references/discovery.md, drift report); a router whose lease or ARP table could not be
read is listed as **Incomplete**, so missing names there are not proof it has none. It also gives scanned hosts
without a MAC the router's (vendor and a new device guess in `discovery/network.json`; not with `--no-write`).
`--range CIDR` and `--vlan ID|NAME` (network.vlans at the device's site; repeatable) keep the MAC fill and the
proposals inside those addresses, for one reviewable commit per VLAN; `--leases-only` skips the audit and leaves
`routeros.json` as it is. The script reads each device
in one SSH session (routers may refuse logins that come too quickly one after another).

A service open to any address also shows how the IPv4 input chain treats new connections to its port (the
deciding rules in order, e.g. `accept in-interface-list=TRUSTED; drop the rest`; jumps are not followed). That is
evidence for the user to judge, not a verdict: the severity stays, and IPv6 is not covered.

It also checks the firewall's structure, the accounts, Wi-Fi and time (IPv4 only):
- `list-bridge-port-<list>-<port>` (high): an interface list that `in-interface-list` drop rules use (e.g. WAN)
  holds a bridge port, not the bridge; routed traffic comes in on the bridge, so those rules never match.
- `input-no-final-drop` (high): the input chain has rules but no drop for the rest (a drop for whole interfaces such
  as `in-interface-list=!LAN` counts, also in a chain input jumps to). Switches and APs without input rules are left
  alone.
- `input-accept-list-<name>` / `input-accept-address-<addr>` (medium): accepted on every port of the router;
  `forward-accept-tunnel-<interface>` (medium): everything from a tunnel (WireGuard, IPIP, OpenVPN …) forwarded to
  any destination. Intended ones (a partner's admin access) are accepted by key.
- `full-user-<name>` (users in group `full` other than the inventory user; `admin` has `default-admin`) and
  `never-logged-in-<name>` (low). The skill's own REST API users (group `hm-api-read` / `hm-api-write`, or the
  host's `routeros_api_ro_group` / `routeros_api_rw_group`) stay unused until `routeros_api.py` reads or applies, so
  theirs is only `info`: listed, not counted, not in the site report.
- Wi-Fi, read only on a device with a wlan/wifi interface (legacy `wireless`, `wifi` or `wifiwave2`, whichever exists;
  pre-shared keys are never read): `wifi-shared-security-<profile>` (SSIDs on different bridges with one key) and
  `wifi-wpa1-<profile>` (WPA1 or TKIP allowed), medium; `wifi-management-protection-off-<profile>`, low.
- `ntp-client-off` (low).

Each finding ends with its key (`ssh-any-address`, `plaintext-www`, `default-admin`, `routerboot-<version>`, …).
When the user decides to keep a device as it is (e.g. management limited by the input firewall or port knocking
instead of a service address), record the decision with its reason in `docs/decisions.md` and the keys in the host
var `routeros_audit_accept: [ssh-any-address, default-admin]` (or group var), then `routeros_audit.py --recompute`.
The report lists them as accepted and gives no fix for them, OVERVIEW.md doesn't count them, and a new finding still
shows; keys that no longer match are listed so the user can remove them. Version keys change with each release, so
accepting an update postpones only that one (a pattern such as `update-7.20.*` accepts a series; patterns never
accept a high finding: references/security.md). Only on the user's request.

The audit never triggers an update check, so `update-<version>` only shows what the device's own last check found.
It also compares the devices (this run and those already in `routeros.json`): a device behind the newest RouterOS
another device on its update channel runs or was offered, while its own check is missing or stale, gets
`behind-fleet-<version>` (low; switches that never check for updates are typical), and a user name whose group
differs between devices gets `user-group-drift-<name>` (info: usually a shared service account with `full` where it
should be `read`). The fleet is only as current as the devices audited; the "Version drift" line marks those behind.

Plain-text services the audit flags: `playbooks/routeros-disable-services.yml` (the report prints the command
for each device in the inventory). `routeros_disable_services` (default `[api, www]`; may add `telnet`, `ftp`,
`api-ssl`, `www-ssl`, `winbox`, never `ssh`) lists what to turn off. Run it with `-l <host> --check` first and
show the user what it would disable; with their yes, run it again with `-e homelab_read_only=false` instead of
`--check` (the guard asks). Without that it changes nothing: appliances are read-only. It reads the services
again afterwards and fails if one is still enabled. It needs a user with write rights (group `full`), not the
audit user.

"Patch my MikroTiks" is two steps, each its own reboot: RouterOS first, then RouterBOOT.

RouterOS behind its channel (`update-<version>`, `behind-fleet-<version>`): `playbooks/routeros-upgrade.yml`.
`-l <host> --check` shows installed → latest as of the device's last update check (it asks no update server, so
"unknown" or an old version is possible: say so). With the user's yes, `-e homelab_read_only=false` checks for
updates on the device, keeps the device's channel, downloads, stops before any reboot when the download did not
complete (full flash: remove old files or unused packages), reboots, waits for SSH and fails unless the new version
runs. Same limits and flags as below, named `routeros_upgrade_many` / `routeros_upgrade_gateway`; a device whose
last check gave no result counts as one that may need the upgrade. Then RouterBOOT, then `routeros_audit.py <host>`.

RouterBOOT behind the installed RouterOS (`routerboot-<version>`): `playbooks/routeros-routerboot-upgrade.yml`,
same flow: `-l <host> --check` shows current → target, `-e homelab_read_only=false` applies it with the user's yes.
It skips CHR/x86 and current devices, stages the firmware, checks the log for "Firmware upgraded successfully",
reboots, waits for SSH and fails unless the new firmware runs; then refresh with `routeros_audit.py <host>`. Say
what the device routes or switches: it is down for a minute or two. It refuses more than one device per run
(`-e routeros_routerboot_many=true` does them one after another) and the device holding this Mac's default gateway
(`-e routeros_routerboot_gateway=true`): its reboot cuts this Mac and Claude off until it is back, so tell the user
first that the session goes quiet. Instead, `/system routerboard settings set auto-upgrade=yes` (a config change)
stages the firmware on each RouterOS upgrade, but it still needs a second reboot.

Management access from anywhere (`ssh`, `winbox`, `www-ssl`, `api-ssl` without an address limit; MAC server,
MAC Winbox or neighbour discovery on all interfaces): `playbooks/routeros-restrict-management.yml` (RouterOS 7),
same flow: `-l <host> --check` shows the plan, `-e homelab_read_only=false` applies it with the user's yes.
- Services get `address=` the IPv4 CIDRs of `network.management_ranges` (homelab.yaml; or the group/host var
  `routeros_management_ranges`). The play refuses when an SSH session of its user on the device comes from
  outside them (the address the device sees, e.g. a VLAN other than MGMT): add that network first. Ask who
  manages the device from elsewhere: they lose access. `routeros_restrict_services` picks the services.
- MAC server, MAC Winbox and discovery move to the interface list `routeros_management_interface_list` (a host
  or group var; names differ per device, the play lists the existing ones). Without it those parts are skipped.
  `routeros_restrict_mac_server` / `routeros_restrict_discovery: false` leave them as they are.

### Configuration as data (REST API, RouterOS 7)

`routeros_api.py` manages a device's configuration from `routeros/<host>.yaml` through the RouterOS 7 REST API
(`/rest` on `www-ssl`), stdlib only. The `community.routeros` API modules (`api_modify`, `api_info`, …) are not
used: they need the `librouteros` Python library in Ansible's Python, which pip would have to add and every
`brew upgrade ansible` removes. Devices are the inventory group `appliances.routeros.group` (default `routeros`);
the REST address is the host var `routeros_api_host`, else `ansible_host`.

Setup, once per device, with the user's yes: two keychain secrets of kind `user_password` (`routeros-ro`,
`routeros-rw`, value `user:password`, 12+ characters of letters, digits and `._-+=@#%^&*!,:`; one pair serves every
device, or host vars `routeros_api_ro`/`_rw` name others), then
`with_secrets.py routeros-ro routeros-rw -- ansible-playbook ansible/playbooks/routeros-api-setup.yml -l <host> --check`
and the same with `-e homelab_read_only=false`. It creates groups `hm-api-read` (read, api, rest-api) and
`hm-api-write` (also write, policy, sensitive, test, reboot, ftp: backup, restore and user paths need them; no
ssh, winbox, web or local, so the user can't log in interactively) and the two users; makes a CA and a server
certificate for the REST address on the device (or uses `routeros_api_certificate`, an existing one; a name with
spaces works: names go into RouterOS commands quoted and escaped) and writes the CA's public certificate to
`ca/routeros/<host>.pem` (commit it: `ca/` holds public CA certificates, see `references/security.md`); enables `www-ssl` with it,
limited to `network.management_ranges`, and refuses when this Mac's SSH session comes from outside them. Plain
`www`/`api` stay off. It reads the state back and fails unless everything planned is in place; a second run plans
nothing. `routeros_api.py info <host>` then checks it (TLS is always verified; the read-only user's group must not
have write, policy, sensitive or a login policy).

Read-only, with `with_secrets.py routeros-ro -- python3 $HM/scripts/routeros_api.py …`:
- `export <host> --paths firewall,dns,…` writes the device's current config of those paths into
  `routeros/<host>.yaml` (read-only fields, counters, dynamic and built-in entries and secrets left out), so the
  first `plan` is empty. Presets: `firewall`, `firewall6`, `dns`, `dhcp`, `addresses`, `interfaces`, `system`; or REST
  paths (`ip/firewall/filter`, `interface/wireguard/peers`, …). Review the file: drop fields not worth managing.
- `plan [<host> …]` compares the data with the device: `+ add`, `~ set`, `- remove`, `> move`, and a plan id.
  Destructive changes are marked: removals (`absent: true`, `managed: exactly`), firewall rule order, the input
  chain, the default route, the address and interface this Mac manages the device through (VLAN parents and
  bridge ports included), an address list holding this Mac's address, `www-ssl`/`ssh`/`winbox`/`api-ssl`, the API
  user and user groups. When the address list can't be read, every interface change counts as one.
- `drift` stores each device's plan in `discovery/routeros-api.json`; `drift_report.py` lists the devices that
  differ (changed outside the skill, or data not applied yet). Ask which side wins: `export` keeps the device's.
- `get <host> <path> [--where field=value]` prints any REST path, e.g. to look before writing data.
- `backup [<host> …]` saves `/export terse` over SSH (the inventory user, as `routeros_audit.py`) into
  `routeros/export/<host>.rsc`, the date line dropped and secret values redacted; `--system` also saves a
  `/system backup` (it holds secrets) into `appliances.routeros.backup_dir` outside Git, mode 0600, the newest
  `backup_keep` per device (it writes a temporary file on the device, so it is a write).

Data format: per path `settings:` (one set of values) or `entries:`. Only listed fields are managed. Entries match
the live entry with the same key fields (defaults per path, e.g. `list`+`address` for address lists, `name` for
most; `key:` overrides); firewall filter/nat/mangle/raw and routing rules match by content, then by a unique
`comment`, and the list order is the rule order (unlisted rules keep their place). Paths whose entries the device
owns (`interface/ethernet`, `ip/service`, `interface/wifi`) only take sets. No secrets in the data (refused):
passwords, private and pre-shared keys are set by hand. RouterOS 7.24 renamed an IP service's `address` to
`available-from`: the two names are one field, so data exported before an upgrade plans no change after it, and
`apply` writes the name the device knows (`info` and the audit read either).

Apply, with the user's yes to the plan shown, under `with_secrets.py routeros-rw -- …`:
`apply <host> --plan-id <id> [--allow-destructive] --apply`. It refuses when the plan differs from the id (the
device or the data changed), and destructive changes need `--allow-destructive` (an explicit yes to those). Then:
an export snapshot (`routeros/export/<host>.rsc`, `--no-export` skips it when SSH is off); safe mode: an on-device
backup `hm-rollback.backup` and a one-shot scheduler job `hm-rollback` that loads it (and reboots) after
`confirm_minutes` (default 5) unless removed; the changes path by path in the data's order (sets, removals, adds in
place, then moves); a new connection reads everything back (verify: the plan is empty); the job and backup are
removed (`--hold` leaves them: check what depends on the change, then `confirm <host> --apply`). When a change
cuts the API off or verify fails, the job restores the device by itself; `rollback <host> --apply` does it now,
`confirm <host> --apply` keeps what was applied. Say before applying that the device reboots if it rolls back.

RouterOS 6, and paths REST lacks or the data shouldn't hold (`/system reset-configuration`, netinstall prep,
CAPsMAN v1 specifics, certificates import, one-off fixes): `playbooks/routeros-command.yml` runs commands over
`network_cli` with `community.routeros.command`, e.g. `-l <host> -e '{"routeros_commands": ["/ip route print"]}'`.
Read-only commands run without a yes: `… print` (not `file=`, `follow`, `interval=`), `/export` (`terse`,
`compact`, `verbose`, `hide-sensitive`; no `file=`), `/ping … count=N`, `/tool traceroute … count=N`,
`/tool torch … duration=N`, `/interface monitor-traffic … once`, `/interface ethernet monitor … once`, nothing
chained (`; { } [ ] $`). Anything else is a change: show the exact commands, get the user's yes, run with
`-e homelab_read_only=false`. A change that should stay belongs in the data (v7) instead; record a one-off in
`docs/decisions.md`.

Coverage: REST exists from RouterOS 7.1 and reaches every menu the console has; `KEYS` in `routeros_api.py` lists
the paths with default keys (interfaces, bridges and VLANs, lists, addresses, pools, DHCP, DNS, address lists,
routes, routing tables/OSPF/BGP, IPsec, WireGuard, queues, users and groups, SNMP, logging, scheduler and scripts,
NTP, netwatch, containers, wifi and CAPsMAN), other paths take `key:`. Firewall writes need the device to answer
within the REST timeout (60 s). v6 has no REST: commands only (above), `routeros_audit.py` and the upgrade
playbooks. CHR vs RouterBOARD: CHR has no `/system routerboard`, no switch chip (`interface/ethernet/switch` paths)
and no wifi; its licence level limits throughput (the audit shows it). RouterBOARDs with 16 MiB flash have little
room for `/system backup` files: `backup --system` and apply remove theirs right away.

Ansible on RouterOS:
- Use `community.routeros` over `ansible_connection: ansible.netcommon.network_cli` with
  `ansible_network_os: community.routeros.routeros` (needs `ansible-pylibssh` or paramiko; agent keys work)
  on RouterOS 6 and 7, hardware and CHR. `community.routeros.facts` and `.command` cover read-only checks.
- Never `raw` or the `ssh` connection: RouterOS waits for a terminal that never answers and the task hangs
  forever. For plain SSH use `ssh -T` with a timeout (as the audit script does).
- `community.routeros.command` always reports `changed`, even for `print`: add `changed_when: false`.
- Put `ansible_user` for the devices in `group_vars/<group>.yml`, not as a group var inside `hosts.yml`:
  `group_vars/all.yml` sets `ansible_user` and a group_vars file wins over inventory-file group vars.
- `/system routerboard` doesn't exist on CHR: guard such commands with the board name from
  `/system resource print`.

## OPNsense firewalls (REST API)

`opnsense_api.py` talks to OPNsense through its REST API (HTTPS, an API key per user); nothing goes through SSH.
Configure the firewalls under `appliances.opnsense` in homelab.yaml:
```yaml
appliances:
  opnsense:
    ca_cert: ca/home-root.pem          # CA of the web UI certificates; empty = the system CAs
    backup_dir: ""                     # config.xml backups outside Git (default ~/.local/share/homelab/opnsense-backups)
    backup_keep: 10
    firewalls:
      - {name: fw1, address: fw1.home.arpa, port: 8443, zabbix_host: fw1.home.arpa, pve_vm: fw1}
```
`name` is lowercase and names the secrets; `address` must be a name or address the web UI certificate lists (TLS is
always verified; there is no switch to turn that off); `site` defaults to the site of the address; `ro`/`rw` rename
the secrets; `pve_vm` marks a virtual firewall (the guest `firmware update --apply` and `package remove --apply` snapshot first, on the firewall's own site's Proxmox). `check_env.py` validates the
block, checks both secrets are defined and does a TLS handshake with each firewall.

Two API users per firewall (System › Access › Users, each with an API key; its file holds `key=` and `secret=`):
- **read-only** (`opnsense-<fw>-ro`) with only these privileges. OPNsense grants a page's reads and writes together,
  so this user is read-only by use: the script sends it nothing but GETs and searches, refuses any other request
  before it is sent, and never calls the endpoints that reload HAProxy or return private keys.

  | Privilege (UI name) | id | for |
  |---|---|---|
  | Lobby: Dashboard | page-system-login-logout | version, uptime, boot time |
  | System: Status | page-system-status | system status messages |
  | System: Firmware | page-system-firmware-manualupdate | update status, plugins |
  | Status: Interfaces | page-status-interfaces | interfaces |
  | System: Gateways | page-system-gateways | gateways |
  | Interfaces: Virtual IPs: Status | page-status-carp | CARP state |
  | Diagnostics: Firewall statistics | page-diagnostics-pf-info | packet filter on/off (the role), loaded rules |
  | Diagnostics: Configuration History | page-diagnostics-configurationhistory | config.xml backup |
  | System: Trust: Certificates | page-system-certmanager | certificate expiry |
  | Services: HAProxy / ACME Client / Zabbix Agent | page-services-haproxy / -acmeclient / -zabbixagent | the plugins, when installed |
  | Firewall: Rules (26.x may show "Firewall: Rules [new]") | page-filter-api | optional: rule count, `rules` |
  | Firewall: Aliases | page-firewall-aliases | optional, `rules`: alias names (a read-only page) |
  | Firewall: NAT: Destination NAT / Source NAT / 1:1 / NPTv6 | page-firewall-nat-portforward-edit / page-filter-snat-api / page-firewall-nat-1-1-edit / page-firewall-nat-npt | optional, `rules`: NAT rule names |

  A missing privilege is reported by name (HTTP 403) and that part is listed as unread, never as healthy; `info`,
  `audit` and `rules` then print one `fix:` line with the exact names and ids and where to add them (System › Access
  › Users › the key's user › Effective privileges). The skill never edits API users: that needs the user manager
  privilege, which lets a key grant itself anything. The audit
  probes two harmless pages outside the list (Status: Services, Diagnostics: ARP Table): when they answer, the key
  can do more than documented (`opnsense-api-key-broad`, medium): remove the extra privileges. The NAT pages, like
  most, carry their writes too: the key stays read-only because the script only searches with it.
- **write** (`opnsense-<fw>-rw`): the read privileges above plus the pages of the writes the user wants (Services:
  Zabbix Agent, Services: HAProxy, System: Firmware). Never an admin.

Both secrets are `kind: env` with the value `KEY:SECRET` (homelab.yaml `secrets:`). The pair is about 160
characters and the keychain prompt of `security add-generic-password -w` keeps only the first 128 (the API then
answers 401): store it with `check_env.py --store opnsense-<fw>-ro` (and `-rw`), which keeps the whole value.
Run everything under `with_secrets.py`:
```bash
with_secrets.py opnsense-fw1-ro -- python3 $HM/scripts/opnsense_api.py info fw1     # -> discovery/opnsense.json
with_secrets.py opnsense-fw1-ro opnsense-fw2-ro -- python3 $HM/scripts/opnsense_api.py audit
with_secrets.py opnsense-fw1-ro -- python3 $HM/scripts/opnsense_api.py backup fw1
```
- `info`: version, update status as last checked, plugins, interfaces, gateways, CARP, whether the packet filter is
  on, and the role: `firewall`, `firewall+haproxy`, `haproxy` (filter off with the HAProxy plugin: a reverse-proxy
  box, so no rule findings) or `router` (filter off without HAProxy: `opnsense-filter-disabled`, low).
  The filter state (`pf.source` in the record): the `Status:` line where an older release sends it; on 26.x, which
  doesn't, Firewall statistics is read twice and the state-table `searches` counter decides (pf counts every packet,
  so it grows while filtering runs and stands still while it is disabled); else no loaded filter rule means
  disabled. When nothing decides, the role is `unknown` and "not read: packet filter" says why.
- `audit`: the same plus findings; `security_audit.py` lists them in the site's report and OVERVIEW.md counts them
  on the firewall's row. Firmware: `opnsense-firmware-update` (medium), `-major-<v>` (low), `-check-failed`,
  `-check-stale` (info; the audit never triggers an update check itself). ACME: `opnsense-acme-expired-<cert>`,
  `-renewal-stale-<cert>` (an enabled entry not renewed within its interval plus 30 days), `-no-auto-renewal` (the
  plugin, automatic renewal or its cron job off), `-expiring-<cert>` (under `--warn-days`, default 21).
  Certificates: `opnsense-cert-expired-haproxy-<cert>` (still in an enabled frontend), `-in-use-`, `-unused-`.
  HAProxy: `opnsense-haproxy-backend-dead-<b>` (it links servers that no longer exist and answers 503 for them),
  `-backend-empty-<b>`, `-down-<b>` (medium when every server is DOWN). The audit also records HAProxy's host
  rules and the ACME certificates' names for `dns_api.py check` (references/dns.md). The Zabbix agent plugin:
  `opnsense-zabbix-agent-unencrypted`, `-remote-commands`, `-stopped`. Backups: `opnsense-backup-missing`,
  `-outdated` (config.xml changed after the newest local copy). Accept one like any other finding
  (references/security.md): `security_audit.accept` for the site, or `security_audit_accept` on an inventory host
  named like the firewall. Firewall rules are only counted: rule search shows every rule only to an admin key, and
  OPNsense 26.x has no rollback for rule changes, so the skill never writes rules. A firewall that doesn't answer
  gets `not-inspected` (high), next to the findings of its last audit, never an empty list ("A device that doesn't
  answer" above).
- `backup`: config.xml (it holds password hashes and keys) into `backup_dir`, never inside the Git repo, mode 0600,
  the newest `backup_keep` per firewall; an unchanged config is not saved twice. Offer it before any change.
- `rules [<fw> …]`: names and counts of filter rules, aliases and NAT rules (destination, source, 1:1, NPTv6) into
  `rules` of discovery/opnsense.json: description, interface, action and on/off, alias name, type and description,
  never sources, targets or alias contents. Sections without their optional privilege are listed as not read.
- `get <fw> <api-path>`: one GET with the read-only key for a read no command covers (e.g.
  `get fw1 core/firmware/info`), instead of a scratch script with the secret. JSON only, values of secret-like keys
  (password, PSK, token, private key …) masked, capped at `--max-chars` (default 20000). It refuses write-like actions
  (`set`, `reconfigure`, `restart` …), the config.xml download and the never-called endpoints, in any spelling.
- `haproxy-sites <fw> [--host NAME] [--json]`: what HAProxy publishes, one entry per host rule: the name and how the
  ACL matches it (exact `hdr`/`ssl_sni`, suffix, prefix, regex …) → the action → the backend and its servers
  (address:port, TLS, live state) → the frontend (mode, TLS) → the certificate the frontend serves for it (the ACME
  entry or certificate by name and refid; "NOT on this frontend" when the ACME entry exists but the frontend lacks
  it; passthrough for SNI frontends). `--host` keeps the rules that match a name, wildcards and patterns included.
  Use it before `publish`/`unpublish` and to answer "where does this name go?".

Writes use the write key and only show what they would do; `--apply` does it (the guard asks; the user's yes first):
- `zabbix-agent set <fw>`: the os-zabbix*-agent plugin's Server, ServerActive, Hostname (`zabbix_host`, else the
  `zabbix.host_match` naming) and PSK (`zabbix.agent.psk_secret`/`psk_identity`, so run it under
  `with_secrets.py opnsense-<fw>-rw zabbix-psk -- …`; `--no-psk` leaves encryption alone). It saves, restarts the
  agent and reads the settings back; the PSK is never printed. The plugin has no HostMetadata field, so
  autoregistration by metadata doesn't match it: create the host in Zabbix instead.
- `haproxy-state <fw> --server <name|address> [--backend B] --state drain|ready|maint`: one server's runtime state,
  e.g. while the host behind it is patched; matched exactly, and the new state is read back. It is not saved: a
  HAProxy reload sets every server back to its configured state. `--match TEXT` instead takes every server whose
  name or address contains the text: it lists them all first and `--apply` sets all of them; it refuses a drain or
  maint that would leave a backend with no server outside DRAIN/MAINT (use `--server` for a deliberate one).
- `publish <fw> --host <fqdn> --to <address:port> [--frontend F] [--like <fqdn>] [--tls-backend]`: publishes a
  service on HAProxy. It creates four objects named after the name, dots and anything but letters, digits and `-`
  as `_` (OPNsense refuses dots in ACL names): server `srv_<n>`, backend `be_<n>` (source hash, health check on),
  ACL `acl_<n>` (`hdr` on an HTTP frontend, `ssl_sni` on an SSL/TCP one) and action `act_<n>` (use_backend), and
  appends the action at the end of the frontend's actions, keeping their order. The frontend is `--frontend`, else
  that of `--like`, else the only enabled frontend that routes by host name; with several it refuses and lists them.
  `--like` also copies the existing site's ACL type and its backend (mode, balancing, health check, persistence) and
  server TLS settings. `--tls-backend`: HAProxy talks TLS to the server (certificate not verified; ignored on an SSL
  passthrough frontend). It refuses when an exact host rule for the name exists (see `haproxy-sites`, or `unpublish`
  it first) and warns when a suffix or pattern rule already matches it (on the same frontend that rule comes first
  and wins). A re-run plans only what is missing and refuses an object of its name that holds other values.
  `--apply`: config.xml backup, server → backend → ACL → action, the action appended to the frontend and the
  order read back, then `configtest`; HAProxy is reconfigured only when the test is clean. If any step fails, the
  objects this run created are deleted newest first, the frontend's actions restored and nothing is reconfigured.
  Public DNS and the certificate stay separate steps: an ACME certificate for the name is added by hand for now
  (`haproxy-sites` shows whether the frontend has one).
- `unpublish <fw> --host <fqdn>`: the reverse for every exact host rule of the name (any names, not only those
  `publish` gave): the actions leave their frontends (the others keep their order, read back), then the actions, the
  ACLs, the backends and the servers are deleted. It refuses, and lists them, when another site still uses one: an
  ACL that names other hosts too, an action OR-ing in another ACL or testing another host, a backend another action
  or a frontend default uses, a server in another backend (an AND-ed condition such as an ACME challenge path belongs
  to the site; that ACL itself stays). Names only matched by a suffix or pattern rule are not removed. ACME is left
  alone: it says which certificate entry no other host rule needs any more, to remove by hand. Same backup,
  `configtest` and reconfigure as `publish`; a failure before the deletions restores the frontends.
  Both use the write key with the Services: HAProxy privilege it already has (plus Configuration History for the
  backup); no new privilege.
- `firmware check <fw>`: asks the mirror for updates (a POST, so the write key) and shows the fresh status.
- `firmware update <fw>`: minor updates only (a major release is done in the web UI). `--apply` first takes a
  Proxmox snapshot (`prepatch-<date>-<time>`) when `pve_vm` is set, on the firewall's own site, and prints
  `snapshot: <name> created`; run it as `with_secrets.py opnsense-<fw>-rw proxmox-rw -- …` (the proxmox-rw token
  writes the snapshot). If it cannot be made (secret missing or locked, guest not found, Proxmox error) it stops
  before the config backup and the update (exit 1) and says why; `--no-snapshot` is the deliberate skip (e.g. a
  snapshot taken by hand) and is printed. Without `pve_vm` it prints `snapshot: none` and goes on: a VM then needs a
  snapshot by hand (`pve_snapshot.py`, references/proxmox.md). In a CARP pair, update the backup node first; it refuses the
  CARP MASTER unless `--master-ok` (fail it over first). It checks again, saves config.xml, starts the update, polls
  the job (HTTP 404/5xx while the web server restarts is normal), waits for the reboot (the boot time changes),
  checks again and verifies the plugins' services. Afterwards compare `uname -r` with `freebsd-version -k` over SSH,
  check Zabbix and fail a CARP pair back. Say first that the firewall reboots: routing stops for a few minutes.
- `package install <fw> <os-plugin>`: a plugin on an up-to-date base (it refuses while updates are pending: update
  first), installed in place and never removed first; one that replaces another (os-zabbix7-agent →
  os-zabbix8-agent) installs over it. It waits for the job, starts the plugin's service and verifies; check the
  plugin's settings afterwards.
- `package remove <fw> <os-plugin>`: destructive, so say so in the plan. `--apply` takes the same Proxmox snapshot
  first when `pve_vm` is set (same `proxmox-rw` secret, same stop on failure, same `--no-snapshot`), then config.xml is saved, the plugin removed, the job awaited, and it checks the plugin is gone and the other
  plugins' services run (its settings normally stay in config.xml). It refuses, unless `--critical-ok` after the
  user's explicit yes, `os-haproxy` on a firewall whose role is `haproxy`, `firewall+haproxy` or `unknown`, and the
  Zabbix agent plugin of a firewall that is a Zabbix host (discovery/zabbix.json, else `zabbix_host` set): remove
  the host from Zabbix first.

SSH fallback, read-only: when the API can't be used, SSH as an admin user can read (`opnsense-version`, `pkg info`,
`pfctl -s info`, `uname -r`). Root's shell is csh (`2>&1` and `$(…)` don't work): wrap commands in `sh -c '…'`;
root may land in the console menu first (8 = Shell). Never change anything over SSH: edits to config.xml outside
the API or web UI get overwritten.
