# Proxmox: VMs and LXC containers

All lifecycle changes go through OpenTofu (`tofu/environments/<env>/homelab.auto.tfvars`
→ `module.vm` / `module.lxc`). The map key is the name; adding a VM = adding an entry.

## Create a VM ("Create a Rocky Linux VM with 4 CPUs and 8 GB RAM")

1. Inputs: name (ask or propose one following existing names), template, size, network.
   - Template: newest `tpl-rocky*` from `discovery/proxmox.json` (template: true) or
     `docs/templates.md`. None? Offer to build one first (templates.md).
   - VMID: `proxmox_inventory.py --next-vmid vms` (LXC: `lxc`) — next free in `vmid_ranges`, checked
     against the snapshot and tfvars. With `vmid_scheme` set, pass `--ip <static ip> --vlan <tag or name from network.vlans>`; the ID
     is derived from them (DHCP guest under a scheme → ask the user for the ID). If the inventory
     summary warns that existing VMIDs don't fit the ranges, ask the user before picking one.
   - Node/storage/bridge: entry overrides → `defaults` in tfvars → `homelab.yaml`. If
     `defaults` isn't filled yet, fill it from `homelab.yaml` (ask for the gaps).
   - Template on another node: see "Storage per node" (`template_node`, or a template on that node).
   - IP: static CIDR if the user gives one or the network has a plan; otherwise `dhcp`.
   - Disk: default 20 GiB unless asked; check free space on the target storage.
   - 8 GB = `memory_mib = 8192`. "4 CPUs" = 4 vCPUs = `sockets` × `cores`: 1 socket unless the VM is larger than
     one host socket (cores or memory), then `numa = true` with the split matching the node (opentofu.md "CPU topology").
   - A Windows VM: `os_type` (e.g. `win11`) and `ansible_groups = ["windows"]` (windows-appliances.md).
   - Tags: follow the existing guests' convention; the template's OS (e.g. `rocky`) can be proposed as one.
2. Add the entry, `tofu fmt`, `validate`, `plan -out`. Expect exactly `+1 create`
   (one `module.vm["<name>"]...vm.this`). Anything else → stop and explain.
3. Present: name, VMID, node, template, 4 vCPU / 8 GiB / disk, network, IP, then apply
   (`with_secrets.py proxmox-rw $STATE -- tofu apply plan.tfplan`).
4. Verify: guest agent reports an IP (refresh snapshot with `--details` or `tofu refresh`
   output), SSH as the user Ansible will use: the `ansible_user` of the host's groups in the inventory
   (`group_vars/linux.yml`, e.g. `root` with the template's keys), else `defaults.admin_user` (`group_vars/all.yml`
   reads it from homelab.yaml). The admin user's
   `ssh_public_keys` may be other systems' keys the Mac's agent doesn't hold, so `Permission denied` as that
   user alone says nothing about the VM. Then cloud-init finished (`cloud-init status --wait`).
5. `tofu_to_inventory.py`, then `ansible <name> -m ansible.builtin.ping` (user, key and jump host exactly as
   later runs resolve them), commit tfvars + inventory: `vm: add <name> (4c/8G, rocky9)`.

## Several similar VMs ("three Kubernetes worker nodes")

Ask what isn't obvious: names (propose `k8s-worker-01..03`), sizes, node spread (on a
cluster, spread across nodes — anti-affinity by hand), IPs, Ansible group (`k8s_workers`).
Add them as separate entries in one plan; expect `+3`. Add the group to `clusters:` in
`homelab.yaml` so patching treats it as rolling. Joining Kubernetes itself is an Ansible
step (ansible.md), done after the VMs are verified.

## Change size

The proxmox-vm module sets `reboot_after_update = false`: OpenTofu never stops or reboots a running VM by itself.
A change that needs the VM off fails the apply instead; one that needs a power cycle is written as a Proxmox
pending change and the apply warns "a reboot is required". Pending changes take effect only when Proxmox starts the
VM again: `pve_guest.py reboot` (a reboot through Proxmox stops and starts the QEMU process), or a shutdown and
start. A reboot inside the guest keeps the same QEMU process and applies nothing. What is pending:
`pve_guest.py pending <guest…>` (read-only, `--all` for every guest) lists `key: current → pending` per guest and
marks a disk whose only change is `aio=io_uring` as aio only; it exits 1 when anything else is pending, so read it
before every power cycle and tell the user what the cycle will apply.
After every apply that changed a VM, read its Proxmox tasks (`proxmox_inventory.py get /nodes/<node>/tasks --param
vmid=<vmid> --param limit=10`): expect only `qmconfig` / `resize`, never `qmshutdown`, `qmstop` or `qmstart` you
didn't ask for.

- CPU / memory: in-place update (`~`); without hotplug it stays pending (the apply warns) → `pve_guest.py pending`,
  then `pve_guest.py reboot` with the user's yes (Start / stop / reboot).
- Disk grow: in-place. Proxmox resizes a running VM's disk online (`PUT /nodes/<node>/qemu/<vmid>/resize`), but the
  bpg provider writes the whole disk on any disk change and treats a disk whose Proxmox config has no `aio=` as an
  `aio` change (its default `io_uring` is what Proxmox leaves out), which needs the VM off
  ([bpg/terraform-provider-proxmox#2858](https://github.com/bpg/terraform-provider-proxmox/issues/2858)). With
  `reboot_after_update = true` (modules before 0.88.2) it shut the VM down, resized and started it; now the apply
  fails with "cannot resize disks while the VM is running" and leaves `aio=io_uring` as a pending change. Check the
  disk first: `pve_guest.py set-aio <guest…>` (or `--all`; read-only, a dry run) lists each disk without `aio=` as
  its exact string and the string with `,aio=io_uring`; a disk it doesn't list is fine, `tofu apply` resizes it
  online.
  - Once per disk, so later resizes run online under OpenTofu (provisioning token, each step with the user's yes):
    1. `pve_guest.py set-aio <guest…> --apply` writes those strings (the guard asks). On a running VM they are
       pending changes (an apply that failed as above left the same).
    2. `pve_guest.py pending <guest…>` must show only `[aio only]` entries (exit 0). Anything else is applied by the
       same power cycle: name it to the user. A resize in between leaves the old `size=` in the pending entry
       (flagged, exit 1): run `set-aio … --apply` again, which writes the string with the new size.
    3. `pve_guest.py reboot <guest…>` (the guard asks; in the user's maintenance window) reboots one guest at a time
       through Proxmox, never forced, and waits for the task, a fresh uptime, nothing pending and the guest agent; it
       stops at the first guest that fails and lists the rest. A VM on the path from the Mac to the Proxmox API is
       fine: the task runs on the node and the script retries until the API answers again (else it names the task
       to check in Proxmox).
    Without the provisioning token the user does the same as root on the node: `qm set <vmid> --scsi0
    '<the exact string>,aio=io_uring'`, then `qm reboot <vmid>`; `pve_guest.py pending` (read-only) checks before
    and after.
  - Until then, resize online without OpenTofu: with the user's yes, the user runs `qm resize <vmid> scsi0 <N>G` as
    root on the node (the same `PUT …/resize`, a `resize` task, no stop); then raise the entry's `size_gib` (root disk
    `disk_gib`) to `<N>` so `tofu plan` shows no changes.
  - Then grow the partition/filesystem in the guest (`growpart` + `resize2fs`/`xfs_growfs`, cloud-init does it on
    next boot for root). On LVM find the PV by its volume group, `pvs --noheadings -o pv_name -S vg_name=<vg>`, never
    by an sdX name (they change between boots), then `growpart` that disk and partition and `pvresize` it. From an
    LVM template ("ISO builds" in templates.md) the PV grows at boot and the root LV doesn't:
    `lvextend -r -L <size> <vg>/root` is a guest change.
- Disk shrink: **impossible in place** → plan shows replace. Refuse unless the user
  explicitly wants a rebuild.
- `replicate=` on disks: the provider always writes `replicate=1` and Packer's proxmox-iso `replicate=0`; VMs made
  by hand have no key (which Proxmox reads as replicate). Neither tool can leave it out. Removing it by hand
  (`qm set <id> --scsi0 <volume>,<the other options>`, a change for the user's yes) causes no drift. It only
  matters with storage replication (ZFS): a template's `replicate=0` doesn't reach its clones, OpenTofu sets theirs.

## Start / stop / reboot

Declarative: `started = false/true` in the entry. One-off power changes go through the API (provisioning token,
`--site N` for another site), each with the user's yes; the guard asks for `qm reboot/stop/shutdown` too.
- `pve_guest.py start <guest…>` starts stopped guests.
- `pve_guest.py reboot <guest…> [--timeout 600]` (the guard asks) reboots running guests through Proxmox, which
  applies their pending changes: read `pve_guest.py pending <guest…>` first and tell the user what it will apply.
  One guest at a time, never forced; it waits for the task, the guest running with a fresh uptime, nothing left
  pending and the guest agent answering (when enabled), stops at the first failure and lists the guests not
  rebooted. A stopped guest is left alone. It survives the Mac losing its route to Proxmox while a guest on that path
  restarts (a router or firewall VM); after the timeout plus 300 s without the API it names the task to check.
- `pve_guest.py shutdown <guest…> [--timeout 180]` shuts running guests down cleanly (ACPI or the guest agent; a
  guest still running after the timeout is reported and left running, never forced); `pve_guest.py stop <guest…>`
  cuts the power, only after a shutdown failed. The guard asks for both.
A guest OpenTofu manages with `started = true` is started again by the next apply: say so, or set `started = false`
in its entry.

## Migrate (cluster only)

Change `node` in the entry → an in-place migration (the modules set `migrate = true`; without it bpg destroys and
re-creates the guest; an environment with its own modules from before 0.61.0 lacks it: check the plan says
update, not replace) when the guest's storage allows it (shared storage, or local with online migration). The
first plan after 0.61.0 may show `migrate` changing on every guest: state only, nothing happens on Proxmox. To a node
with other storage (`proxmox.nodes`)
the disks would have to move too: read the plan; if it says replace, stop. HA-managed guests: migrate through `ha-manager` instead and tell the user.
Approval required.

## Storage per node

Storage comes from `homelab.yaml` (`proxmox.default_storage`, `lxc_storage`, `image_storage`), mirrored in
tfvars `defaults` (`datastore`, `lxc_datastore`, `image_datastore`). LXC root filesystems need a storage with
`rootdir` content, VM disks one with `images` (the snapshot shows each storage's content).
A node whose storage differs (a cluster without shared storage, one node on LVM among ZFS nodes) gets an entry in
`proxmox.nodes` (`{pve3: {default_storage: local-lvm}}`) and the same in `defaults.node_datastores`
(`pve3 = { datastore = "local-lvm" }`). On a listed node that entry replaces VM and LXC storage (LXC falls back to
the node's own `datastore`, never to a site pool the node may not have); images use its `image_datastore`, else
the site's. An entry's own `datastore` always wins. The drift report's "Storage" section lists storage that a node
lacks or that doesn't take the content it is used for: fix those before a plan.

Templates on local storage: a VM may name `template_node` when the template is on another node. The provider
then clones there and migrates the clone, which only works when the VM's storage has the same name on both nodes
(e.g. `local-zfs` on each ZFS node). A node with other storage (LVM) needs its own template, built on that node
(templates.md "A node with its own storage"); its entry uses that template's VMID and no `template_node`.

## PCI passthrough (GPU, NIC, HBA)

Only through resource mappings: a raw PCI ID needs `root@pam`, which the skill's tokens are not.
1. The user creates the mapping on Proxmox (Datacenter → Resource Mappings → PCI Devices → Add: an ID like `gpu`,
   the device on each node that has it; IOMMU must be on). The skill does not.
2. The provisioning token needs `Mapping.Use` on that mapping: the "PCI passthrough" grant in
   `docs/proxmox-tokens.md` (missing there: copy it from the template's), run by the user on a node.
3. Entry: `node` set explicitly (the validation refuses a VM with devices but no node), `pci_devices =
   [{ mapping = "gpu", pcie = true }]` (`hostpci0`, `hostpci1`, … in list order; also `rombar`, left out meaning
   off as the provider writes it, `rom_file` under `/usr/share/kvm/` on the node, `xvga` for the primary GPU), and
   `machine = "q35"` for `pcie = true`. Adding devices to an existing VM is an in-place change that needs a power
   cycle (approval item); `machine` on an existing VM changes its hardware: ask first.
An existing VM that passes a raw ID (`hostpci0: 0000:01:00,...`) stays unmanaged until it uses a mapping.
`pve_pci_mapping.py plan <vm> [--id ID] [--site N]` (read-only token, changes nothing) reads the VM's config and
its node's PCI devices and prints the exact steps with the IDs Proxmox reports (vendor:device, subsystem, IOMMU
group): `pvesh create /cluster/mapping/pci …` (a value without a function, `0000:01:00`, maps the whole device,
every function, as Proxmox's "all functions" does), the `Mapping.Use` grant of step 2, `qm shutdown`, `qm set
<vmid> --hostpciN mapping=<id>,…` keeping the options (PCI-Express, ROM-BAR, ROM file, primary GPU), `qm start`
and a check in the guest. Show them; the user runs them as root on a node (the skill has no root path and runs
none). It reuses a mapping that already holds the device on the node, says when a hostpciN needs nothing, and in a
cluster lists the same device on other online nodes as an optional extra `--map` (only if the VM should run
there). Several devices in one hostpciN (`;`) or a mediated device it can't plan. Then a new snapshot
(`proxmox_inventory.py --details`) lets `tofu_import_plan.py` import the VM.
A VM with a passed-through device can't live-migrate and runs only on nodes where the mapping has a device, so it
stays pinned to its `node`; a move ("Migrate") is offline and only to another node of the mapping. Don't put it
under HA unless every HA node has the device mapped.

## LXC containers

`containers` map in tfvars. Template file IDs come from the node's `vztmpl` content
(`pveam available` / `pveam list <storage>` run by the user, or the snapshot `--details`).
Unprivileged + nesting by default. Changing `template_file_id` later is ignored (no rebuild).

A template not on storage yet: an `lxc_templates` entry (a dated file name as the key, `url`, `checksum`) and
`template = "<key>"` in the container instead of `template_file_id`; OpenTofu has the node download and check it
(`proxmox_download_file`, like base images). The checksum is required: Proxmox's own templates list their
`sha512sum` in the index `pveam` reads (`aplinfo-pve-<major>.dat` on download.proxmox.com), others need
`checksum_algorithm` for the distribution's file (e.g. `sha256` for SHA256SUMS). It lands on the default node's
image storage unless the entry sets `node`/`datastore` (a storage with `vztmpl` content, see the snapshot): on
local storage it must be on the container's node, on shared storage one entry serves every node. A file already
on storage is refused (never overwritten): use its `template_file_id`, or import it
(`id = "<node>/<storage>:vztmpl/<file>"`, opentofu.md "Imports"). An entry still named by a container can't be
removed; switch that container to the same file's `template_file_id` first (it is ignored after creation anyway).

**Baseline for a new container** ("LXC templates like my VM templates"): LXC has no cloud-init and Packer builds no
containers; Proxmox sets only hostname, network, DNS and root's keys. Don't build own container templates (`pct
template`): they go stale. After `tofu apply`, with the container running, `ansible-playbook
playbooks/lxc-baseline.yml -e proxmox_node=<node's inventory host> -e vmids=<vmid>[,…]` (`--check` first; the guard
asks) gives it the state of a VM from the templates: packages updated, openssh-server/sudo/python3 (stock Rocky
images have no sshd), `defaults.admin_user` with `defaults.ssh_public_keys` and passwordless sudo,
`templates.root_ssh_keys`, `sshd_hardening`, `unattended_updates` (the node's site's values), and root's console
password when run under the templates' root-password secret (`PKR_VAR_root_password_hash`). It runs on the node
and sends `files/lxc-baseline.sh` to `pct exec <vmid> -- /bin/bash -s` on stdin, so the container needs no SSH yet
and no line can run on the node itself (Proxmox doesn't quote a `pct exec` command line: a multi-line command
through `community.proxmox.proxmox_pct_remote` runs its later lines on the node). It waits for the first boot to
finish before apt (Proxmox's Debian/Ubuntu images regenerate a shared snakeoil key in a first-boot job that apt's
debconf lock makes fail; it regenerates the key if that job failed) and creates `/run/sshd` for socket-activated
sshd (Ubuntu 24.04), and masks the units a container fails on every boot (`files/lxc-known-failures.sh`). Debian,
Ubuntu and RHEL-family containers; run it again any time. Then add the container to
the inventory and check it with `ansible <name> -m ansible.builtin.ping`.

## Privileged → unprivileged LXC

The fix for the audit's `lxc-privileged-<vmid>`. `pct restore --unprivileged 1` is one command; the work is in what
it breaks. Every step that changes something needs the user's yes; downtime for the container's services.
1. **Inputs**, read-only: `ansible-playbook ansible/playbooks/lxc-unprivileged-check.yml -e proxmox_node=<node> -e
   vmid=<vmid>` (container running). Save its output: Docker networks are lost with an old Docker directory.
2. **Plan** from it, with the user:
   - NFS/CIFS mounted inside: an unprivileged container can't. The node mounts the share (its fstab) and passes it in
     as `mpN: <node path>,mp=<path>`; the group that grants access (e.g. `users` 100 on 0770 media folders) is
     mapped 1:1: `lxc.idmap` lines (`u 0 100000 65536`, `g 0 100000 <gid>`, `g <gid> <gid> 1`, `g <gid+1>
     <100000+gid+1> <65536-gid-1>`) and `root:<gid>:1` in the node's `/etc/subgid`.
   - Devices (`/dev/dri` for transcoding): `devN: /dev/dri/renderD128,gid=<the container's render gid>` replaces
     `lxc.cgroup2.devices.allow` and `lxc.mount.entry`.
   - Docker: features `nesting=1,keyctl=1` replace `lxc.apparmor.profile: unconfined`, `lxc.cgroup2.devices.allow:
     a`, `lxc.cap.drop:`. With OpenZFS ≥ 2.2 (`zfs version` on the node) `overlay2` works on a ZFS subvolume, so
     `/var/lib/docker` on an ext4 zvol device mount can become an `mpN` volume (in backups; a device mount is not).
     Its images, containers and networks start empty: pull each image by the digest the check listed (an updater
     such as Watchtower would otherwise upgrade the app mid-move), recreate each network with the same subnet,
     gateway and options (`com.docker.network.bridge.name`: monitoring may watch that interface), copy named
     volumes, and start the updater last.
   - Files or accounts with ids above 65535 end up unmapped (`nobody`): fix them first. FreeIPA/SSSD users (the
     check's "directory users") have such ids: they can't log in unless an `lxc.idmap` line maps their range
     (and `/etc/subuid`/`subgid` allow it), so such a container may better stay privileged (accept the finding).
   - Device nodes outside `/dev` (the check's section; e.g. Debian's postfix copies `/dev/random` and `urandom`
     into `/var/spool/postfix/dev/` at every start): an unprivileged restore can't create them and fails. Delete
     them with the container stopped (`pct mount <vmid>`, then under `/var/lib/lxc/<vmid>/rootfs`; `pct unmount`)
     right before the step 3 backup; postfix's copies are recreated and not needed.
   - A kernel NFS server inside (the check's "NFS server": nfsd can't run unprivileged): keep the container
     privileged and accept the finding, serve the share from the node or a VM, use a userspace server
     (NFS-Ganesha), or, when the clients are containers on the same node, give them the data as bind mounts.
     Samba works unprivileged.
   - Mount points without `backup=1` (the check's "NOT IN BACKUP"): vzdump skips them, so the restore neither
     brings back nor id-shifts their data. Set `backup=1` for the step 3 backup when the data fits, else shift it
     in place (below). Bind and device mounts are never in a backup: their files keep their ids on the node.
   - Zabbix: a maintenance window for the container and any host that checks its web service
     (`zabbix_api.py maintenance start --hosts …`).
3. **Backup** in stop mode (`vzdump <vmid> --mode stop --storage <backup storage>`), protected; note its volume id.
4. **Restore** over the container: `pct restore <vmid> <backup volume> --unprivileged 1 --storage <storage>
   --force` (it replaces the disks; device mount points are not in the backup and stay as configured). A failed
   restore has already removed the container: it stays down until the rollback restore of step 5. Then the
   config changes of step 2 (`pct set`, or the node's `/etc/pve/lxc/<vmid>.conf` for `lxc.` lines), start, and
   the Docker steps inside.
5. **Verify**: services up (web 200, logins, monitoring without problems), the check again (no `lxc.` lines,
   nothing under mount paths), then one backup of the new container. Rollback: restore the step 3 backup without
   `--unprivileged`. Keep that backup, an old zvol and copied config files until the user approves deleting them.
   Update the tfvars entry (`unprivileged = true`, mount points, `device_passthroughs`, the `lxc.idmap` lines as
   `idmaps`; opentofu.md "Entry attributes") when OpenTofu manages the container.

**In place**, for a container whose data is too big for a stop-mode backup (ZFS subvolumes; every step with the
user's yes): stop it, `zfs snapshot -r` of each of its datasets (the rollback: `zfs rollback` and
`unprivileged: 0`), shift every file's uid and gid by +100000 on the node (`chown -h` per file, so symlinks stay
links; chown clears setuid/setgid bits, so put the mode back; POSIX ACL entries name ids too: `getfacl` before,
`setfacl` with the shifted ids after), set `unprivileged: 1` in `/etc/pve/lxc/<vmid>.conf` together with the step 2
changes, start, verify as in step 5. Ids above 65535 and
device nodes outside `/dev` need the same handling as for a restore. Destroy the snapshots only after the user
approves.

**After any mount point change** (a new `mpN`, a device mount replaced by a volume): the root filesystem must have
nothing under the mount path. A snapshot backup mounts the root snapshot, then each mount point's on top, and ZFS
refuses a non-empty directory (`zfs_mount_at() failed: directory is not empty`), so the next nightly backup fails.
`lxc-unprivileged-check.yml` checks it (ZFS subvolume or directory storage) and lists leftover `@vzdump`
snapshots of a failed run; remove those with the user's yes (`zfs destroy <dataset>@vzdump`). Run one backup right
away and check it before deleting the backup from before the change.

## Importing existing resources

For guests listed as "Not managed by OpenTofu" in the drift report:
1. Refresh the snapshot (`proxmox_inventory.py --details [--site N]`), then
   `tofu_import_plan.py [--site N] [--guest NAME|VMID ...]`. For each guest without a tfvars entry it prints an
   `import {}` block and a `vms`/`containers` entry with what Proxmox has now (cores, memory, swap, disks and
   datastores, `extra_disks`, bridge, VLAN tag, the NIC's `mac_address`, static address and gateway, further NICs
   as `extra_nics`, LXC DNS, tags, `cpu_type`, `on_boot`, `protection`, `description`, `started`, `unprivileged`,
   `nesting`, and the settings of opentofu.md "Entry attributes" an imported guest keeps: sockets, NUMA,
   ballooning, disk options, start order, no cloud-init drive or serial port, a CD-ROM, UEFI with its EFI disk and
   TPM state, PCI devices by resource mapping, LXC features, mount points, devices and console, ...). A comment above an entry lists what the first plan will still change, the few settings the
   modules don't carry (disk I/O limits, NIC rate limit, ...) and provider defaults it writes again: show the user
   that list; it is part of the import decision. An older environment's `variables.tf` lacks the newer
   attributes: they become such notes, or a blocker where the plan would remove or rebuild something (mount
   points, extra NICs, a non-Linux OS type, `q35`, UEFI, the EFI disk, the TPM state, PCI devices, LXC
   devices);
   `init_repo.py --sync-managed` first. An attribute is left out only where Proxmox's value equals what the
   environment would set anyway: its own `optional()` default in `variables.tf` (a site may default
   `tablet_device = false`), else the template's; a setting unset in Proxmox that such a local default would set
   becomes a note.
   A Windows VM (`ostype` `win*`) gets `ansible_groups = ["windows"]` with a comment line: otherwise Linux plays on
   `site_<name>` would reach it over plain SSH (the Linux playbooks skip it with `:!windows`, `group_vars/windows.yml`
   sets its connection).
   A guest without Proxmox tags that discovery knows (matched to its inventory host like `guest_map.py` does) gets
   a line `# suggested tags (from discovery, not set): debian, docker`: its OS and container runtime only, never a
   guessed purpose. `tags` stays unset; offer them to the user, adding them later is an in-place change.
   A guest that is already an Ansible host gets `ansible_host` with the inventory's address where the
   `ansible_hosts` output would compute another one (a multi-NIC VM whose agent lists the WAN first); an older
   `variables.tf` without the attribute gets a note instead (opentofu.md "Entry attributes").
   Guests it can't represent (a raw PCI ID, see "PCI passthrough", USB or a mediated device, a root disk other than
   `scsi0`, VLAN trunks, NICs, PCI devices, mount points or LXC devices numbered with a gap) get no entry: leave them unmanaged and record why in `docs/decisions.md`. A gap
   (net0, net2; mp0, mp1, mp4) can't be expressed: the provider numbers NICs and mount points by list position, so
   a later change would write them renumbered (a VM's NIC into another PCI slot, a mount point's volume into a
   second slot while the old one stays). The way in is renumbering
   in Proxmox, by the user as root with the guest stopped (`/etc/pve/lxc/<vmid>.conf` or
   `/etc/pve/qemu-server/<vmid>.conf`; a VM's guest then sees the moved NIC as a new one), then a new snapshot.
2. With the user's choice of guests: `--write` creates (or extends) `imports.tf` in the environment and adds the
   entries inside the `vms`/`containers` maps of `homelab.auto.tfvars`; it never changes an existing entry. By hand
   instead, the block is:
   ```hcl
   import {
     to = module.vm["name"].proxmox_virtual_environment_vm.this
     id = "<node>/<vmid>"
   }
   ```
   (LXC: `module.lxc["name"].proxmox_virtual_environment_container.this`.)
3. `tofu fmt homelab.auto.tfvars imports.tf` (only the files the import wrote; a `variables.tf` whose site defaults
   were changed by hand is a locally edited file that `--sync-managed` leaves alone, so reformatting it is the
   user's call), then plan (the read-only token is enough). The goal is `N to import, 0 to add, 0 to destroy` and **no
   replace**; each guest's updates must be the listed ones plus the tag `tofu`, the default description where it has
   none, and import noise that sets nothing on Proxmox (`vm_id`, `timeout_start`, `migrate`). Anything else: fix the
   entry (opentofu.md "Entry attributes") and plan again. Check the `ansible_hosts` output change too: each
   imported guest's `ansible_host` there must be the address Ansible reaches it on (after the apply,
   `tofu_to_inventory.py` warns about any that replaces a different one from `hosts.yml`). `clone` and the LXC `template_file_id` are ignored after
   creation, so the entries name the guest itself and a placeholder.
4. Approval, apply, remove the `import` blocks (or `imports.tf`), commit.
Never import by recreating. If a guest can't be represented without replacement, leave it
unmanaged and record why in `docs/decisions.md`.

## Backup jobs

drift_report.py lists guests "in no backup job" (from `/cluster/backup` in `discovery/proxmox.json`). Before
changing anything, show the user the jobs (`jq .backup_jobs discovery/proxmox.json`: schedule, storage,
`all`/`vmid`/`exclude`/`pool`) and ask which job each guest belongs in. Often the fix is an `all` job with
`exclude`, or a pool job, rather than a longer VMID list.

- **Declarative (preferred)**: `backup_jobs` in the site's `homelab.auto.tfvars`, the map key being the job ID;
  `backup-jobs.tf` in the environment turns each into a `proxmox_backup_job`. (An environment without that file:
  copy it from the template's `tofu/environments/homelab/`.) Bring a job under OpenTofu before changing it:
  1. The snapshot's `backup_jobs[]` has the ID (the import ID) and the main settings: schedule, storage,
     all/vmid/exclude/pool, node, enabled, comment. The plan in step 3 shows the rest.
  2. Entry plus a temporary import block (in `backup-jobs.tf` or an `imports.tf` next to it):
     ```hcl
     import {
       to = proxmox_backup_job.this["<job id>"]
       id = "<job id>"
     }
     ```
     ```hcl
     backup_jobs = {
       "<job id>" = { schedule = "<as now>", storage = "<as now>", all = true, exclude = [105] } # or vmid / pool
     }
     ```
  3. `tofu plan`: the goal is `1 to import, 0 to add, 0 to change`. Each `~` line is a setting the entry lacks
     (mode, compress, prune_backups, notes_template, mailto, fleecing, …): copy the job's value into the entry and
     plan again. A setting the object has no attribute for: tell the user, add it to the variable and the resource
     in `backup-jobs.tf` (the provider's `proxmox_backup_job` arguments).
  4. Approval, apply, remove the import block, commit. Only then the intended change (e.g. a guest into `vmid` or
     out of `exclude`), as its own plan: expect `1 to change` on that job.
- **Token rights**: the import only reads the job, which the provisioning token may; changing or creating one
  needs more, and without it the API answers 403. Offer the optional
  grant in the repo's `docs/proxmox-tokens.md` ("Storage-level rights": which rights, and why only on that storage) —
  the user runs it on a node — or the GUI instead:
  Datacenter → Backup → the job → Edit → add the guests. Re-run `proxmox_inventory.py` and drift afterwards.
- **Restore test** ("are the backups restorable?"): the repo's `docs/recovery.md` "Restore test": a copy on a
  new VMID with new MACs on an isolated bridge, boot, check, remove; each step a command the user approves.

## Secure Boot certificates (Microsoft 2023 CA)

The Microsoft UEFI certificates of 2011 expired in June 2026; new shim, Windows boot manager and DBX updates are
signed only with the 2023 CA. A VM whose EFI disk has `pre-enrolled-keys=1` but not `ms-cert=2023k` (no marker:
2011 only; `2023` or `2023w`: partly enrolled) can stop booting after such an update. Proxmox VE 9.2 warns at start;
`security_audit.py` lists them as `pve-efi-ms-cert-<vmid>`. Disks without pre-enrolled keys (Secure Boot off, legacy
2 MB `efitype`) are not affected. The fix, per VM, with the user's yes (a write and a restart):
1. Windows with BitLocker: suspend it in the guest first (`manage-bde -protectors -disable C: -RebootCount 1`), or
   the changed keys make it ask for the recovery key.
2. Shut the VM down, `qm enroll-efi-keys <vmid>` on its node (Proxmox VE 9 with current qemu-server; PVE 8 lacks
   it), start it. The config then shows `ms-cert=2023k`.

A template: clones inherit its EFI disk, so enroll each clone before its first start.

## API endpoints

Any node of a cluster serves the whole cluster's API. `proxmox.endpoint` (and `sites[].proxmox.endpoint`) takes
several addresses in priority order, as a YAML list or comma-separated:
`config_set.py 'proxmox.endpoint=["https://pve1…:8006", "https://pve2…:8006"]'`. The scripts, and `with_secrets.py`
for OpenTofu and Packer, use the first that accepts a connection and say on stderr when it isn't the first; a
refused token or certificate does not move on (every node would refuse it). All addresses share `ca_cert`,
`verify_tls` and the tokens. `check_env.py` checks each (`proxmox:tls#N`): one that is down is a warning while
another answers. Suggest a second node when the cluster has one and the only endpoint is a node that gets
patched. A DNS name or a keepalived VIP in front of the nodes is the alternative (one address, no list).

## Several sites

A site is a location: home, a rented server, family's house reached over VPN. One site needs nothing (no
`sites:`). For more, list them in homelab.yaml, the default site first; its Proxmox is the `proxmox:` block or
`sites[0].proxmox` (one of the two, the same keys):
```bash
init_repo.py --name-default-site home --dry-run   # first: make the existing site explicit (setup does this)
config_set.py 'sites+={name: offsite, label: Rented server, ranges: [192.0.2.0/24], proxmox: {endpoint: "https://…:8006", tokens: {read_only: proxmox-offsite-ro, provisioning: proxmox-offsite-rw}}}'
```
- `--name-default-site` (each step with the user's yes; `--steps ranges,vlans,group` runs only some): names
  `sites[0]`, proposes its `ranges` from `authorized_ranges` and the VLAN CIDRs (check each is at this
  location), tags VLANs without a site with it (one every site has: `site: all`) and adds `site_<name>` to
  `hosts.yml` with every host in no site group (hosts from `tofu_hosts.yml`: re-run `tofu_to_inventory.py`).
  With it done, a second site is purely additive. `config_set.py 'network.vlans+=…'` tags a new VLAN with the
  only site; with several, give `site:`.
- Name: lowercase letters, digits and `_` (it becomes the Ansible group `site_<name>`); the user chooses it
  when adding the site — there is no rename yet. `label` is free text for reports. `ranges`: the site's
  networks (the drift report labels devices there). `proxmox` (optional: a site may have only a NAS and a
  router) takes the same keys as the `proxmox:` block, with its own tokens (docs/proxmox-tokens.md, run on
  that site's Proxmox) and secrets entries.
- Inventory: each host is in at most one `site_<name>` group (`hosts.yml`); none = the default site. Once the
  default site has a name, the inventory drafts put its hosts in `site_<default>` too and
  `init_repo.py --add-site <default>` writes its `group_vars/site_<default>.yml`. Target a
  site with Ansible patterns: `-e target='site_offsite:&linux'`. Site settings (DNS, NTP, mirrors) go in
  `group_vars/site_<name>.yml` (`init_repo.py --add-site` writes it with `ansible_group_priority: 10`, so site
  settings win over OS groups on purpose). `check_env.py` and the drift report flag hosts in two site groups and
  groups with no site in homelab.yaml.
- Login user: `group_vars/all.yml` reads `defaults.admin_user` from homelab.yaml at every run, so a host with no
  `ansible_user` of its own or from a group logs in as that user. A site whose guests have another admin user
  sets `ansible_user: <user>` in `group_vars/site_<name>.yml`. With its priority 10 that also wins over other
  groups' `ansible_user` (e.g. `linux.yml: root`) for the site's hosts; host_vars still win.
- Read-only: `proxmox_inventory.py --site offsite` → its part of `discovery/proxmox.json` (`--all-sites` reads
  each and carries on past an unreachable one); `proxmox_to_inventory.py --site offsite` drafts into `site_offsite`.
  The drift report covers every site (VMIDs are shown as `<site>/<vmid>`: they repeat across sites).
- `pve_snapshot.py --site offsite …`; without `--site` a guest named as its inventory host takes the site of its
  `site_<name>` group (VMIDs: the default site); patch-linux.yml uses the host's site by itself. `with_secrets.py <secret>`
  connects to the site whose tokens name that secret.
- Provisioning there: `init_repo.py --add-site offsite` (after the site is in homelab.yaml) scaffolds its
  OpenTofu environment `tofu/environments/offsite` (own state; fill `defaults` from `sites[offsite].proxmox`) and a
  `site.tf` in it and in the default environment: with_secrets.py tells OpenTofu the token's site, so a plan with
  the wrong site's token fails before touching that Proxmox. Then everything in opentofu.md with `--site offsite`
  (`tofu_init.py`, `tofu_to_inventory.py` → `tofu_hosts-offsite.yml`, hosts in `site_offsite`) and that site's
  tokens (`$W proxmox-offsite-rw $STATE -- tofu plan …`, from `tofu/environments/offsite`).
- VMIDs: `--next-vmid vms --site offsite` checks that site's snapshot and environment only (IDs repeat across
  sites). A site may set its own `vmid_ranges`, `vmid_scheme` and `templates` (build network) in its entry;
  otherwise the top-level ones apply. `network.vlans` entries name a `site` (a VLAN only there; `site: all` =
  every site on purpose; none = every site too): `--vlan <name>` resolves with the site's VLANs.
- Network scans: `nmap_scan.py [<ranges>] --site offsite` / `ssh_probe.py --site offsite` → its part of `discovery/network.json`.
  `ssh_probe.py <ip>` without `--site` files each address under its inventory host's site (else the site whose
  ranges hold it) and logs in as that host's `ansible_user`.
  `network.excluded_hosts` and `discovery.ignore_unmanaged` take `{ip: 10.0.0.5, site: offsite}` next to plain
  addresses (plain = every site) — needed when sites reuse the same private ranges. A named
  `ignore_unmanaged` entry (`{ip, name, mac}`) without `site` applies at every site.
- With two or more sites `check_env.py` (`sites:ambiguous`) and the drift report ("Site ambiguity") flag what
  "no site" leaves open: VLANs without a site, a VLAN name shared by entries not all tied to one site,
  overlapping or missing `ranges`, inventory hosts in no site group, `clusters:` groups across sites, plain
  excluded/ignored addresses inside ranges two sites share.
- Templates: templates.md "Another site". Node patching: patching.md "Patch Proxmox nodes" with `--site`.

## Cloud-init and SSH keys

Keys come from `defaults.ssh_public_keys` (agent public keys). Cloud-init user data only
applies at first boot, so key changes on existing VMs are an Ansible job (ansible.md),
not a tofu change — `user_account` is ignored after creation for that reason. First-boot extras (packages, a
runcmd) go in a vendor-data snippet (`cloud_init_snippet`, opentofu.md "Entry attributes"), not in the template.
