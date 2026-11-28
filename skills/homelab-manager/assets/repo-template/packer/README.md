# packer/

Versioned VM templates, built by Packer. Existing templates are never overwritten: every build is a new template
`tpl-<distro><version>-<date>` with a new VMID, recorded in `docs/templates.md`.

- `linux/` — from official cloud images. OpenTofu imports the image as a **base** template
  (`tofu/…/homelab.auto.tfvars` → `base_images`); Packer `proxmox-clone` clones it, boots it with a temporary
  static IP, installs cloud-init + QEMU guest agent + updates, makes SSH key-only (`sshd_hardening`), sets
  automatic updates (`unattended_updates`: distro, security or off), cleans and trims it.
- `debian-iso/`, `rocky-iso/` — from the installer ISO (preseed / kickstart), on LVM with a fixed root LV;
  no base needed. The installer fetches its answers over HTTP from this Mac (ports 8100–8199).
- `linux/scripts/site.d/` — your own build steps, run in every build (see its README). The skill never replaces them.

```bash
python3 <skill>/scripts/packer_vars.py      # writes site.pkrvars.hcl in each directory from homelab.yaml
cd packer/linux
packer init .
with_secrets.py proxmox-rw -- packer build -var-file=distros/rocky9.pkrvars.hcl -var-file=site.pkrvars.hcl \
  -var base_vm_id=9000 -var vm_id=9051 -var build_date=20261116 .
```
`site.pkrvars.hcl` (node, storage, build network, build settings, root keys, ISO settings) comes from
`homelab.yaml` (`templates:`); it is gitignored, so don't edit it: change homelab.yaml and run `packer_vars.py`.
With several sites (`sites:` in homelab.yaml) each has its own `site-<name>.pkrvars.hcl` with `site = "<name>"`;
build with that site's token (`with_secrets.py <its provisioning secret>`) — a token of another site makes the
build fail.
