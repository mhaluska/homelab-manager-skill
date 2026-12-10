# OpenTofu

Layout: `tofu/modules/{proxmox-vm,proxmox-lxc,cloud-image-base}`, one environment per
directory under `tofu/environments/` (default `homelab`; another site: its name, proxmox.md "Several sites").
Provider: `bpg/proxmox`.
Desired state is data in `homelab.auto.tfvars`; edit data, not module calls. Besides guests and base images it
holds `lxc_templates` (proxmox.md "LXC containers") and `backup_jobs` (`backup-jobs.tf`, proxmox.md "Backup jobs").

## Entry attributes

Optional per `vms`/`containers` entry (the default is what the template always did, so leaving them out changes
nothing): `ipv4_gateway` (else `defaults.ipv4_gateway`; a guest on another VLAN needs its own), `on_boot` (true),
`protection` (false), `description`, `mac_address` (else Proxmox picks one; an imported guest keeps its own);
VMs also `cpu_type` (`x86-64-v2-AES`), `pci_devices` and `machine`
(proxmox.md "PCI passthrough"); `dns_servers`/`dns_domain`: a VM's fall back to `defaults.dns_*`, a
container's to the node's DNS (not `defaults`). `protection = true` sets the Proxmox protection flag: Proxmox refuses to delete the guest or
its disks, so a plan that destroys it fails at apply. Offer it for guests whose loss hurts (DNS, the NAS, the
state bucket); turning it off is its own change and plan.
`ansible_groups` (the generated inventory's groups; a Windows VM `["windows"]`) and `ansible_host`: the address
the `ansible_hosts` output exports, instead of the computed one (the static address, else the first extra NIC's,
else for a VM the guest agent's first address that is neither loopback nor link-local `169.254.*`, in the agent's
interface order: a router's WAN may come first). `tofu_to_inventory.py` warns about a host with no address or a
link-local one: set `ansible_host` on its entry.
`tofu_hosts*.yml` loads after `hosts.yml` and wins, so `tofu_to_inventory.py` warns when a generated address
replaces a different hand-written one; set `ansible_host` on the entry when the hand-written one is right.

Settings an imported guest keeps (`tofu_import_plan.py` sets them from the snapshot; left out, the module plans what
it always did). Both kinds: `startup = { order, up_delay, down_delay }` (seconds), the NIC's `firewall` and `mtu`.
VMs: `os_type` (`l26`; e.g. `win11`, `other`), `sockets`, `numa`, `cpu_flags` (`["+aes"]`),
`memory_floating_mib` (ballooning minimum), `scsi_hardware` (`virtio-scsi-single`), `tablet_device`, `agent_trim`
(fstrim after a disk move), `queues` (NIC multiqueue); the root disk's `disk_cache` (none), `disk_discard` (`on`),
`disk_iothread` (true), `disk_ssd` (true), `disk_backup` (false: backups skip it), and the same `cache`, `discard`,
`iothread`, `ssd`, `backup` per `extra_disks` item (default: discard on, iothread, no ssd flag). A VM that never
had cloud-init: `cloud_init_drive = false` (no drive; the address, DNS, admin user and snippets then don't apply,
the guest keeps its own), `serial_socket = false` (no serial0), `cdrom` (its drive on ide2: `"none"` or an ISO
file ID; only without the cloud-init drive, which uses ide2).
Containers: `keyctl`, `fuse`, `mknod`, `mount_types` (`["nfs", "cifs"]`) next to `nesting`; `features = false`
for no features line at all (a privileged container without one: Proxmox lets only root@pam change a privileged
container's features); `console_mode` (`tty`), `tty_count`, `console`; `mount_points`, a list numbered mp0, mp1,
... in order: `{ volume, path, size_gib, backup, read_only, mount_options, acl, quota, replicate, shared }`, where
`volume` is a storage for a new volume, the volume ID of an existing one (`tank:subvol-202-disk-1`) or a host path
for a bind mount (adding or changing one needs root@pam). Removing or reordering items changes the container's
mount points, and a removed volume's data may go with it: treat it like a disk change (approval).
`device_passthroughs`, a list numbered dev0, dev1, ... in order: `{ path, mode, uid, gid, deny_write }` (host
devices such as `/dev/dri/renderD128` with `gid` the container's render group, proxmox.md "Privileged →
unprivileged LXC"). Only root@pam may add or change a `devN`, like a bind mount, and the skill's tokens are not:
the user changes it by hand (`pct set <vmid> -dev0 /dev/dri/renderD128,gid=104`), it is copied into the entry,
and the plan must then show no change for it.
`idmaps`, the container's custom `lxc.idmap` lines in their order: `{ type, container_id, host_id, size }` (`u 0
100000 65536` is `{ type = "uid", container_id = 0, host_id = 100000, size = 65536 }`). Raw `lxc.*` lines reach
root@pam only: the API token never sees them, so neither the snapshot nor `tofu_import_plan.py` can, and an entry
without them makes the provider remove them (the container's files then map to other host ids). The planner puts
a comment above every unprivileged container: check `/etc/pve/lxc/<vmid>.conf` on the node and copy any lines into
`idmaps`. Changing them is root@pam only too: by hand in that file, then copied into the entry; the plan shows no
change.

CPU topology (VMs): vCPUs = `sockets` × `cores` (`cores` is per socket; Proxmox shows the product as the VM's
CPUs). A VM that fits in one host socket stays at 1 socket (`sockets` left out): no gain from more, and a later
migration to a single-socket node is simpler. A new VM with more vCPUs than one host socket has cores, or more
memory than one socket's share of the node's RAM, gets `numa = true` and `sockets` × `cores` split to match the
node (e.g. 2 sockets × 8 on a 2-socket node for 16 vCPUs); ask when the count doesn't divide evenly. The node's
sockets and cores per socket are in `discovery/proxmox.json` (`nodes[].sockets`, `cores_per_socket`).
`drift_report.py` lists, as information, VMs larger than one socket on a multi-socket node without NUMA, and VMs
with several sockets on a single-socket node.

UEFI (VMs): `bios` (`seabios`; `ovmf` for UEFI), `efi_disk = { datastore, type, pre_enrolled_keys }` (the UEFI
variables; `type` `4m`, or `2m` for older VMs; `pre_enrolled_keys` false, true for Secure Boot with the
distribution's and Microsoft's keys, needs `4m`), `tpm_state = { datastore, version }` (a vTPM; `version` `v2.0` or `v1.2`); a `datastore` left
out is the root disk's. Left out: SeaBIOS, no EFI disk, no TPM, as before. A Windows 11 VM (cloned from a Windows
template, windows-appliances.md) needs `bios = "ovmf"`, `efi_disk = { pre_enrolled_keys = true }` (4m),
`tpm_state = {}` (v2.0), `machine = "q35"` and `os_type = "win11"`. The EFI disk's `type` and `pre_enrolled_keys`
and the TPM `version` count at creation only (the module ignores later changes): the provider would replace the
whole VM for a new type or version and write a new, empty EFI disk for new keys, losing the boot entries and Secure
Boot keys or the TPM's secrets (BitLocker). Changing a `datastore` moves the disk with its data (a power cycle:
approval). Removing `efi_disk` or `tpm_state` from an existing VM's entry removes the disk and what it holds: never
without the user's yes. Proxmox's `ms-cert` marker (proxmox.md "Secure Boot certificates") is not an attribute:
OpenTofu leaves it alone.

IPv6 (both kinds): `ipv6_address` is `auto` (SLAAC), `dhcp` (DHCPv6) or address/prefix (`fd00:10::21/64`);
`ipv6_gateway` (else `defaults.ipv6_gateway`, often the router's link-local `fe80::1`) is used only with a static
address, since SLAAC and DHCPv6 take it from the router advertisement. Without `ipv6_address` the guest gets no
IPv6 settings (as before). On an existing VM it only changes the cloud-init drive, which the guest reads at a later
boot; read the plan and tell the user (a container gets it right away).

Several NICs (both kinds): the entry's `bridge`, `vlan_id`, `mac_address`, `ipv4_*`, `ipv6_*`, `firewall` and `mtu`
(VM `queues`) stay the first NIC (net0, a container's eth0); `extra_nics` lists the others, net1, net2, ... in
order: `{ bridge (else defaults.bridge), vlan_id, mac_address, firewall, mtu, ipv4_address, ipv4_gateway,
ipv6_address, ipv6_gateway }`, plus for a VM `model` (`virtio`; `e1000`, `e1000e`, `rtl8139`, `vmxnet3`), `queues`
and `disconnected` (link down), for a container `name` (else eth1, eth2, ... by position). An extra NIC's gateways
are its own, never the defaults; when the default route is on one of them, set the entry's `ipv4_gateway = ""` (no
gateway on the first NIC instead of `defaults.ipv4_gateway`). A VM's extra NIC addresses go to cloud-init
(ipconfig1, ...) and have none unless set; a container's extra interface gets `dhcp` unless set. The provider
numbers NICs by position, so there is no gap (net0, net2): inserting or removing an item renumbers the later NICs,
and a VM's guest may see a renumbered NIC as a new one (another PCI slot): add at the end, remove only with approval.

Cloud-init snippets (VMs): `cloud_init_snippet` names a file in `tofu/snippets/` (example:
`example-vendor-data.yaml`) passed as vendor data, which merges with the built-in user data, so the admin user
and keys keep working. `cloud_init_user_snippet` passes user data instead, which replaces the admin user and keys:
the file must create them itself, or the VM is locked out. Propose vendor data unless the user needs user data.
Both need `defaults.snippets_datastore` (homelab.yaml `proxmox.snippets_storage`, per site; a storage whose
content includes `snippets` in `discovery/proxmox.json`, else the user enables it: Datacenter → Storage → Edit →
Content) and SSH to the node (providers.tf, the agent's key). The file is uploaded as `vm-<vmid>-vendor-data.yaml`
(or `-user-data`), on the VM's node. Like the user account it counts at creation only: editing the file or the
attribute later changes nothing on the VM (Ansible does that). Removing the attribute from an existing VM deletes
the uploaded file the VM still points to, and Proxmox then can't rebuild its cloud-init drive (the VM may not
start): keep it in the entry for the VM's life.

The variables refuse a bad `ipv4_address` (not `dhcp` or address/prefix), a bad `ipv6_address` or `ipv6_gateway`,
`vlan_id` outside 1–4094, a VMID below 100, an extra disk on `scsi0` or an unknown bus, an `extra_nics` item with
a bad MAC, VLAN, address, model or a container interface name used twice (or eth0), a `bios`, EFI disk `type` or
TPM `version` other than the ones above, and an unknown `checksum_algorithm`; the error names the entry.
A static address without a gateway (on any NIC), or with one outside its subnet, is a warning in the plan ("Check
block assertion failed"): set the entry's `ipv4_gateway`, or tell the user the guest has no default route. So is
an IPv4 gateway on more than one NIC (several default routes).

## Running

Always through the secrets wrapper, from the environment directory. `$STATE` = the
`opentofu.state_secret` when `state_backend` is `s3` or `http`, nothing for local state (SKILL.md §5):
```bash
W="python3 $HM/scripts/with_secrets.py"
$W $STATE -- python3 $HM/scripts/tofu_init.py      # once, and after provider/backend changes (local: no $W needed)
tofu fmt -recursive ../../ && tofu validate        # no secrets needed
$W proxmox-rw $STATE -- tofu plan -out=plan.tfplan -no-color
$W proxmox-rw $STATE -- tofu apply plan.tfplan
rm plan.tfplan
$W $STATE -- python3 $HM/scripts/tofu_state_copy.py   # remote state only: right after every apply ("Local copies")
```
- `-auto-approve` is denied by the guard. The saved plan is the approval artefact.
- After an apply with a remote state (`s3`, `http`), always run `tofu_state_copy.py` (with `--site N` for another
  site's environment), also after a failed apply that changed something. It runs without a prompt; if it fails,
  say so in the report.
- Read-only questions (`plan -refresh-only`, `output`, `show`) can use `proxmox-ro`.
- `.terraform.lock.hcl` is committed; run `tofu init -upgrade` only on purpose, and say so.

## State

State holds resource details (and sometimes cloud-init data), so it never goes into Git.
`backend.tf` only names the backend type; `tofu_init.py` passes the settings from homelab.yaml.
- **local** (default): `~/.local/share/homelab/tofu-state/<site>/<env>.tfstate` on this Mac
  (`opentofu.local.path` overrides; with several environments it must contain `{env}`, as must a set
  `opentofu.s3.key` — tofu_init.py refuses otherwise), directory mode 700, file locking. Make sure Time Machine (or
  another backup) covers it; losing it means re-importing every resource (the repo's `docs/recovery.md`).
- **s3**: any S3-compatible bucket — MinIO, Garage, AWS (`opentofu.s3.*`), locking via a lockfile
  next to the state (`use_lockfile`), credentials `ACCESS_KEY_ID:SECRET_ACCESS_KEY` in the keychain
  (`homelab/s3-state`, kind `s3_credentials`). Turn on bucket versioning so old states can be restored.
- **http** (GitLab-managed state): `opentofu.gitlab.url` (`https://gitlab.example`) and `opentofu.gitlab.project`
  (path `group/project` or numeric id). One state per environment, named `<env>` (Operate → Terraform states in
  GitLab), locked by GitLab, with version history and GitLab's backups. Credentials `user:token` in the keychain
  (`opentofu.state_secret`, e.g. `gitlab-state` → `homelab/gitlab-state`, kind `http_credentials`): a personal or
  project access token with the `api` scope and the Maintainer role on the project (Developer can't write or lock).
  `check_env.py` checks the scope, the role and that each state answers; `opentofu.gitlab.ca_cert` (a PEM file)
  only for that check when the GitLab CA is trusted in the macOS keychain alone (OpenTofu reads the keychain).
- Switching backend: change `opentofu.state_backend`, then `tofu_init.py -- -migrate-state -force-copy`
  (`-force-copy` answers OpenTofu's copy question, which `-input=false` can't ask) — that moves state and
  overwrites what the new backend holds, so explain it and get a yes first. `tofu_init.py` rewrites `backend.tf`.
  Then `tofu plan`: no changes. The old local file stays: move it aside once the remote state works.
- **GitLab caveats** (tell the user before switching): when the GitLab host (or the Proxmox node it runs on) is
  managed by this same state, a broken GitLab blocks every plan that would fix it — the local copies below are the
  way out. Every plan and apply needs GitLab reachable from the machine running tofu (internal or public URL);
  the state traffic never goes through a remote site (its VPN is only for its Proxmox API, as before). A GitLab
  outage blocks all environments until the local fallback.
- Locked state: someone/something else is running. Do not `force-unlock` without approval and
  without checking nothing is running (`ps aux | grep tofu`).

### Local copies

A remote state (`s3`, `http`) is never the only copy: `tofu_state_copy.py` (`$W $STATE --`, no prompt) pulls it
into `copies/<env>/` next to the local state path (default `~/.local/share/homelab/tofu-state/<site>/copies/<env>/`,
mode 700, files 600, covered by the Mac's backup) as `<env>-<UTC time>-serial<N>.tfstate` and keeps the newest
`opentofu.state_copies` (default 10). It never prints the state; a failed copy exits non-zero with the reason.
`--list` shows the copies. `check_env.py` warns when the newest copy is older than the remote serial.

### Local fallback

When the remote is unreachable and must be worked around (GitLab itself is down and managed here), with the
user's yes for each step:
1. Newest copy: `tofu_state_copy.py --list` (last line). Copy it to the local state path,
   `cp <copy> ~/.local/share/homelab/tofu-state/<site>/<env>.tfstate` (with `opentofu.local.path` set: that
   file), `chmod 600` it. Never work on the copy itself.
2. `config_set.py opentofu.state_backend=local`, then `tofu_init.py -- -reconfigure` (no migration: the remote
   can't be read). `tofu plan`: only the changes made after that copy, if any.
3. Warn the user: **no remote locking** now — only one operator may work, and no other Mac or CI job may plan or
   apply against the remote state until the way back is done. Fix GitLab (or its node), then come back at once.

Way back, with the remote reachable again: `config_set.py opentofu.state_backend=http` (or `s3`), then
`check_env.py`: its `tofu:fallback:<env>` line compares the local file with the remote serial. Only when the local
serial is newer (or equal) and the lineage is the same, `$W $STATE -- python3 $HM/scripts/tofu_init.py --
-migrate-state -force-copy` (it overwrites the remote state). A newer remote serial means someone applied there
meanwhile: stop and sort it out with the user, never migrate. Afterwards `tofu plan` (no changes),
`tofu_state_copy.py`, and move the local file aside.

## Plan review — detail

Classify each change. Common causes of unexpected **replace** with bpg:
| Attribute | Why it replaces | Fix |
|---|---|---|
| map key renamed | address changed | `moved { from = module.vm["a"] to = module.vm["b"] }` |
| `vm_id`, `node_name` (non-migratable) | identity | revert the change |
| disk shrink | impossible in place | revert, or approved rebuild |
| `clone` block | (ignored in our module) | check a hand-written resource didn't miss `ignore_changes` |
| LXC `operating_system`, `unprivileged` | container rebuild | revert, or approved rebuild |
| LXC `dns_servers`/`dns_domain` on an existing container | may rebuild with some provider versions | read the plan; revert unless a rebuild is approved |
After a guest is destroyed on purpose: regenerate the inventory, then `forget_host.py <name> --dry-run` and, with
the user's yes, without `--dry-run` (references/discovery.md), so drift and the audit stop listing it.
A destroy or replace of a guest with `protection = true` fails at apply: turn protection off in a separate,
approved change first. A destroy of `…proxmox_virtual_environment_file.cloud_init` while its VM stays means a
snippet attribute was removed: put it back (the VM still uses the file).

A container's `- idmap` or `- device_passthrough` in a plan means stop, never apply: the entry lacks lines only
root@pam can write back, and removing them changes the container's file ownership or takes its devices away. Copy
them from `/etc/pve/lxc/<vmid>.conf` into `idmaps` / `device_passthroughs` and plan again.

Unexpected `~ update` on many resources usually means a provider upgrade or a default
changed — explain, don't apply blindly.

## Imports

Use `import {}` blocks (proxmox.md has the address/ID format). `tofu import` CLI and
`tofu state rm/mv` need approval (the guard asks). Never remove something from state
to "fix" a plan; that leaves an orphan resource.

## Adding modules

Only when a need repeats (e.g. Proxmox pools, SDN, firewall). Same conventions: module
owns one concern, variables typed and documented, `lifecycle.ignore_changes` for
attributes that must not trigger rebuilds, `tofu validate` + `fmt` clean, docs updated.
