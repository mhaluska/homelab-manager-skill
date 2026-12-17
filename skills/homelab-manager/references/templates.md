# VM templates (Packer)

Two layers, both immutable:

1. **Base** — the official cloud image imported as a Proxmox template by OpenTofu
   (`base_images` in tfvars, VMIDs in `vmid_ranges.base_images`). Name `base-<distro><ver>-<date>`.
2. **Template** — Packer `proxmox-clone` of a base (`packer/linux`): updated packages, `qemu-guest-agent`,
   `cloud-init`, key-only SSH, cleaned and trimmed. Name `tpl-<distro><ver>-<date>`, VMIDs in `vmid_ranges.templates`.

Or, for an LVM root, a template straight from the installer ISO ("ISO builds" below), without a base.

Build settings, `templates.sshd_hardening` and `templates.unattended_updates` in homelab.yaml (a site's own
under `sites[].templates`), go into the site's pkrvars file (`packer_vars.py`, step 3): `sshd_hardening` (default true: a drop-in
`/etc/ssh/sshd_config.d/01-homelab.conf` with `PasswordAuthentication no`, `PermitRootLogin prohibit-password`;
cloud-init keys keep working) and `unattended_updates` (`distro` by default: as the image ships, which on Ubuntu
installs security updates; `security`: automatic security updates on every distro, never a reboot; `off`: only
the patch playbooks update). Ask the user before changing either for a site and record the choice with
`config_set.py` (`'templates.unattended_updates=off'`, `'sites[<site>].templates.sshd_hardening=false'`), not
in `docs/templates.md`: the pkrvars files are gitignored and regenerated. Templates built earlier keep what
they had: say so when a VM from one shows up in a security audit with password logins.

VMs clone a specific template VMID; `clone` is ignored after creation, so a new template
never rebuilds existing VMs.

## Official images (verify URLs and checksums at build time — they move)

| Distro | Dated image (pin this in tfvars) | Checksums | Default user |
|---|---|---|---|
| Rocky 9 | `https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base-9.<minor>-<YYYYMMDD>.0.x86_64.qcow2` (after the next point release: `…/vault/rocky/9.<minor>/images/x86_64/`) | `CHECKSUM` in same dir | `rocky` |
| Debian 13 | `https://cloud.debian.org/images/cloud/trixie/<YYYYMMDD-NNNN>/debian-13-genericcloud-amd64-<YYYYMMDD-NNNN>.qcow2` | `SHA512SUMS` | `debian` |
| Ubuntu 24.04 | `https://cloud-images.ubuntu.com/noble/<YYYYMMDD>/noble-server-cloudimg-amd64.img` (qcow2) | `SHA256SUMS` | `ubuntu` |

List the directory (`curl -fsSL <dir>/`) for the newest dated build. Rocky 10 and other x86-64-v3 distros don't
boot on the `x86-64-v2-AES` CPU type: build with `cpu_type = "x86-64-v3"` (`packer/rocky-iso/distros/rocky10`
sets it; `templates.cpu_type` for a clone build) on a node whose CPU has AVX2, and give the VM entries
`cpu_type = "x86-64-v3"` too.

Use a dated URL in tfvars, never `latest`: the checksum is of one build, and `latest` moves on. `checksum` is required (`checksum_algorithm = "sha512"` for
Debian's SHA512SUMS): Proxmox refuses a tampered or truncated download. Fetch the checksum file with `curl -fsSL`
(no secrets involved). `allow_unverified_image = true` skips the check; only for a base imported before 0.54.0.

## Build or update a template ("Update the Rocky Linux Packer template")

1. Inspect: existing `tpl-rocky*` and `base-rocky*` (snapshot + `docs/templates.md`).
   Which VMs use which template is not tracked by Proxmox after cloning — use the
   `template_vm_id` values in tfvars.
2. Base still current? If the distro has a newer point release, add a new `base_images`
   entry (new name + VMID) → plan (`+2`: download + VM) → apply with approval.
   Otherwise reuse the existing base — package updates happen in Packer anyway.
   The download needs a file storage on the node with `import` content (`iso` for `.img` entries with
   `content_type = "iso"`): a dir/NFS/CIFS storage, never a zfspool or LVM, which the module falls back to when
   `defaults.image_datastore` is unset. Check the snapshot's storage content (`proxmox_inventory.py` lists it; the
   drift report's Storage section flags a base whose storage can't take it) and set `defaults.image_datastore`.
   If no storage has it, adding `import` to one is a storage change for the user's yes. Proxmox accepts the
   plan either way and fails only at apply.
3. `python3 $HM/scripts/packer_vars.py` writes `site.pkrvars.hcl` in every build directory from `homelab.yaml`
   (`templates:` — node, storage, `build_network` with `vlan` and `dns`, the build settings above, `cpu_type`,
   `root_ssh_keys`, the ISO keys, `disk_cache` for the ISO builds' disk: `none` by default, e.g. `writeback` to
   match the VMs), each its default when unset. A clone build (`packer/linux`) keeps the base image's disk and its
   cache mode. Never write these files by hand: they are
   gitignored and regenerated, so a value belongs in `homelab.yaml` (`config_set.py`). `--check` says whether
   they are current. It stops with the reason on a value Packer would refuse (gateway outside the subnet, VLAN
   not in `network.vlans`, no node). Build IP must be free: check `discovery/network.json` and ping it first.
4. Next template VMID in range, `build_date=$(date +%Y%m%d)`. If a template with that name
   already exists (second build today), append `-2`; never use `-force`.
5. ```bash
   cd packer/linux                 # a call of its own: the directory stays for the next calls
   packer init .
   packer validate <vars> .
   python3 $HM/scripts/with_secrets.py proxmox-rw -- packer build <vars> .
   ```
   Builds take 5–15 minutes: run in the background and report when done.
6. Verify: template exists, agent enabled; optionally clone a throwaway test VM
   (with approval), check `cloud-init status`, `systemctl is-active qemu-guest-agent`, SSH,
   then destroy it (with approval).
7. Record a row in `docs/templates.md` (name, VMID, date, base, notes) and commit.
8. Existing VMs keep their old template. Offer — don't do — moving tfvars defaults for
   *new* VMs to the new template.

## Root access, the site hook

- `templates.root_ssh_keys`: root logs in with these keys. They go to `/etc/ssh/authorized_keys/root` (sshd reads
  it beside `~/.ssh/authorized_keys`; `cleanup.sh` deletes every `~/.ssh/authorized_keys`), and cloud-init's
  `disable_root` is off. Empty (default): root has no keys; `sshd_hardening` still allows root by key only.
- A root password (console login): a crypt hash (`openssl passwd -6`), never in homelab.yaml. Store it as a
  keychain secret of kind `env` with `env: PKR_VAR_root_password_hash` and add its name to the build's
  `with_secrets.py` call. Without it root stays locked.
- `packer/linux/scripts/site.d/*.sh`: this repo's own build steps (agents, CA certificates, …), run as root in
  every build after provisioning and before `cleanup.sh`, in name order. They belong to the user: the skill
  never replaces them. Non-secret settings for them go in `templates.site_env`; `HM_BUILD` and `HM_DISTRO` say
  which build runs. Prefer a key in homelab.yaml when one exists; a hook is for what the skill has none for.

## ISO builds (LVM)

`packer/debian-iso` (netinst + preseed; `distros/debian12`, `debian13`) and `packer/rocky-iso` (boot ISO +
kickstart; `distros/rocky9`, `rocky10`) install from the ISO onto LVM: VG `debian`/`rhel`, LV `root` and LV
`swap` at exact sizes. Clones grow the partition and the PV to their disk; the root LV keeps its size
(`lvextend -r` when needed). Packer can't set the tablet device: VMs get theirs from OpenTofu (`tablet_device`).
Same steps as above, no base and no `base_vm_id`, with these `templates` keys:

- `lvm`: `disk_gib` (25), `root_gib` (10), `swap_gib` (2), `fs` (ext4 on Debian, xfs on Rocky). VM entries
  from the template need a disk of at least `disk_gib` (the drift report flags a smaller one).
- `iso_storage`: a file storage with `iso` content on the build node (`local` by default); Proxmox downloads
  the pinned ISO itself. `mirrors.debian` / `mirrors.rocky`: package mirror during the install (no trailing
  slash). `timezone` (Etc/UTC).
- `build_network.dns` is required: the installer resolves the mirror with it.
- The installer fetches its preseed/kickstart over HTTP from this Mac, on a port 8100–8199: the build network
  must reach the Mac there (routing, firewall). Check before the first build; a build that waits at the
  installer's network step until the SSH timeout is that.
- Pin the ISO in `distros/` (point release, checksum from `SHA512SUMS` / `CHECKSUM`), never `current` or `latest`.

## Stopping or watching a build

- Stop: `kill -INT <pid of with_secrets.py>`. The signal reaches Packer, which cancels and deletes the
  half-built VM. Never `kill -9`: that leaves the VM (see Failures).
- Stuck downloading the ISO or image: `pvesh get /nodes/<node>/tasks --typefilter download` shows the task;
  stopping it (`pvesh delete /nodes/<node>/tasks/<UPID>`) needs the user's yes.
- The installer's screen: `qm monitor <vmid>` then `screendump /tmp/<vmid>.ppm` on the node (read-only), or the
  web console.

## Another site

Templates are per Proxmox: a site with its own (proxmox.md "Several sites") builds its own, from its own bases
(`base_images` in its environment's tfvars). Use that site everywhere above: its snapshot
(its part of `discovery/proxmox.json`), VMIDs with `--next-vmid templates --site <site>`, its token.
`packer_vars.py --site <site>` (or `--all`) writes `site-<site>.pkrvars.hcl` with `site = "<site>"`: pass it
instead of `site.pkrvars.hcl`, and the build fails at once if the token is another site's. `sites[].templates`
keys override the top-level `templates` ones, except `build_network`, `node`, `storage` and `iso_storage`: the
top-level ones are the default site's, so another site sets its own `build_network` (a free IP in its ranges)
or `packer_vars.py` stops with an error. A site that builds no templates simply has no `sites[].templates`
block: `--all` skips it with a note (and `--all --check` stays a usable health check). Record the site in the
`docs/templates.md` row.

## A node with its own storage

Without shared storage a template serves only nodes where the VM's storage has the same name (proxmox.md
"Storage per node"). For a node with other storage (`proxmox.nodes`): a base image on that node (`base_images`
entry with `node`; its storage follows the node) and a template built there — the same steps, with that node and
its `default_storage` in the Packer vars (`node`, `storage`) and a VMID of its own. Record the node in the
`docs/templates.md` row, and rebuild it together with the others when a distro gets a new template.

## Retiring templates

Keep `templates.keep_versions` per distro. A template may be deleted only when no tfvars
entry references its VMID and no linked clones exist (`--details` shows `base-…` disk
references). Deletion is an approval item. Bases follow the same rule against templates.
Removing a `base_images` entry also deletes its downloaded file, which needs `Datastore.Allocate` on the image
storage (`docs/proxmox-tokens.md` "Storage-level rights"). Without it the destroy stops with a 403 after the base
VM is gone: offer the grant, or the user deletes the file on the node (`pvesm free <volume>`) and a refresh-only
apply drops it from the state.

## Failures

- SSH timeout: build IP wrong/taken, bridge wrong, a missing VLAN tag (`templates.build_network.vlan` on a
  VLAN-aware bridge whose untagged traffic goes elsewhere), or image default user mismatch. ISO builds: the
  installer couldn't fetch its preseed/kickstart (ports 8100–8199 on the Mac) or the mirror (`build_network.dns`).
- ISO build ends in "Timeout waiting for SSH" but the network is fine: the installer may have stopped at an error
  screen. Look at the console (screendump, "Stopping or watching a build"): "GRUB installation failed" or
  "Failed to run preseeded command" (late_command). Alt+F4 shows the installer log (`sendkey alt-f4` in
  `qm monitor`), Alt+F2 a shell, e.g. `ls -l /target/etc/resolv.conf` for a dangling resolver link.
- "failed to download ISO with all the provided URLs" (Packer) or an x509 "not trusted" error (tofu) while
  `proxmox:tls` is OK: the CA is in `ca_cert` but not trusted in the macOS keychain, which Go tools use. Run
  `check_env.py` and give the user its `proxmox:tls:go` command; `PACKER_LOG=1` shows the real cause.
- `403`: provisioning token lacks `VM.Clone`/`Datastore.AllocateSpace` on the storage — granted to
  both the token and its user (privilege separation).
- Cloud-init didn't run: base lacks a cloud-init drive — `cloud-image-base` adds one; a base
  created by hand might not.
- Packer leaves a half-built VM on failure: it's in the template VMID range; tell the user,
  delete with approval.
