# Rocky Linux template from the boot ISO with a kickstart, on LVM (references/templates.md "ISO builds"). Shared
# scripts from ../linux/scripts: provision.sh, the site hook site.d/*.sh, cleanup.sh. Packer can't set the tablet
# device: VMs from the template get theirs from OpenTofu (tablet_device).
locals {
  template_name = "tpl-${var.distro}${var.distro_version}-${var.build_date}"
  site_note     = var.site == "" ? "" : " Site ${regex("^${var.site}$", var.proxmox_site)}."
  build_addr    = split("/", var.build_ip)[0]
  hostname      = "${var.distro}${var.distro_version}"
  # temporary password of the build user "packer" (removed by scripts/remove-build-user.sh)
  build_password = uuidv4()
  # dracut network on the kernel command line, so the installer can fetch the kickstart
  # (ens18: the first virtio NIC on Proxmox's i440fx machine)
  boot_ip   = "ip=${local.build_addr}::${var.build_gateway}:${cidrnetmask(var.build_ip)}:${local.hostname}:ens18:none nameserver=${var.build_dns}"
  boot_args = "inst.text inst.ks=http://{{ .HTTPIP }}:{{ .HTTPPort }}/ks.cfg ${local.boot_ip}"
  boot_command = var.boot_menu == "grub" ? [
    # GRUB (Rocky 10): its command line ("c") instead of editing a menu entry, so menu positions don't matter.
    # Keys typed while GRUB loads a file are lost, so wait until vmlinuz/initrd are loaded: through BIOS disk
    # calls that is slow, more so with the ISO on NFS (a 1 s wait lost the initrd line: kernel panic).
    "<wait>c<wait>",
    "linux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=${var.iso_label} ${local.boot_args}<enter><wait15>",
    "initrd /images/pxeboot/initrd.img<enter><wait60>",
    "boot<enter>",
    ] : [
    # isolinux (Rocky 9): <up> selects "Install Rocky Linux", <tab> edits its kernel line
    "<up><wait><tab><wait>",
    " ${local.boot_args}",
    "<enter>",
  ]
  site_scripts = [for f in sort(fileset("${path.root}/../linux/scripts/site.d", "*.sh")) : "${path.root}/../linux/scripts/site.d/${f}"]
}

source "proxmox-iso" "rocky" {
  insecure_skip_tls_verify = var.insecure_skip_tls_verify
  node                     = var.node
  vm_id                    = var.vm_id
  vm_name                  = local.template_name
  template_name            = local.template_name
  template_description     = "Built by Packer from ${var.iso_file} on ${var.build_date} (LVM: VG ${var.vg_name}, LV root ${var.root_lv_mib} MiB ${var.root_fs}, LV swap ${var.swap_lv_mib} MiB). homelab-infrastructure/packer/rocky-iso${local.site_note}"
  tags                     = "template;${var.distro};lvm"

  boot_iso {
    type             = "ide"
    iso_url          = "${var.rocky_mirror}/${var.distro_version}/isos/x86_64/${var.iso_file}"
    iso_checksum     = var.iso_checksum
    iso_storage_pool = var.iso_storage
    iso_download_pve = true
    unmount          = true
  }

  bios            = "seabios"
  machine         = "pc"
  os              = "l26"
  cores           = 2
  memory          = 2048
  cpu_type        = var.cpu_type
  scsi_controller = "virtio-scsi-single"
  qemu_agent      = true

  disks {
    type         = "scsi"
    disk_size    = "${var.disk_gib}G"
    storage_pool = var.storage
    format       = "raw"
    cache_mode   = var.disk_cache
    discard      = true
    ssd          = true
    io_thread    = true
  }

  network_adapters {
    bridge   = var.bridge
    model    = "virtio"
    vlan_tag = var.build_vlan == 0 ? "" : "${var.build_vlan}"
  }

  cloud_init              = true
  cloud_init_storage_pool = var.storage

  # The installer fetches the kickstart from this Mac: the build network must reach it on these ports
  # (references/templates.md "ISO builds").
  http_port_min = 8100
  http_port_max = 8199
  http_content = {
    "/ks.cfg" = templatefile("${path.root}/http/ks.pkrtpl", {
      ip       = local.build_addr
      netmask  = cidrnetmask(var.build_ip)
      gateway  = var.build_gateway
      dns      = var.build_dns
      hostname = local.hostname
      password = local.build_password
      timezone = var.timezone
      major    = var.distro_version
      mirror   = var.rocky_mirror
      vg       = var.vg_name
      root_fs  = var.root_fs
      boot_mib = var.boot_mib
      root_mib = var.root_lv_mib
      swap_mib = var.swap_lv_mib
    })
  }

  boot_wait    = "10s"
  boot_command = local.boot_command

  ssh_username = "packer"
  ssh_password = local.build_password
  ssh_host     = local.build_addr
  ssh_timeout  = "40m"
  task_timeout = "10m"
}

build {
  sources = ["source.proxmox-iso.rocky"]

  provisioner "shell" {
    execute_command = "chmod +x {{ .Path }}; sudo env {{ .Vars }} {{ .Path }}"
    script          = "${path.root}/../linux/scripts/provision.sh"
    env = {
      HM_SSHD_HARDENING     = var.sshd_hardening ? "1" : "0"
      HM_UNATTENDED_UPDATES = var.unattended_updates
      HM_ROOT_SSH_KEYS      = base64encode(join("\n", var.root_ssh_keys))
      HM_ROOT_PASSWORD_HASH = var.root_password_hash
    }
  }

  provisioner "shell" {
    execute_command = "chmod +x {{ .Path }}; sudo env {{ .Vars }} {{ .Path }}"
    script          = "${path.root}/scripts/finalize.sh"
    env = {
      HM_VG          = var.vg_name
      HM_ROOT_LV_MIB = "${var.root_lv_mib}"
      HM_SWAP_LV_MIB = "${var.swap_lv_mib}"
    }
  }

  provisioner "shell" {
    execute_command = "chmod +x {{ .Path }}; sudo env {{ .Vars }} {{ .Path }}"
    scripts         = concat(local.site_scripts, ["${path.root}/../linux/scripts/cleanup.sh"])
    env             = merge(var.site_env, { HM_BUILD = "rocky-iso", HM_DISTRO = "${var.distro}${var.distro_version}" })
  }

  provisioner "shell" {
    execute_command = "chmod +x {{ .Path }}; sudo env {{ .Vars }} {{ .Path }}"
    script          = "${path.root}/scripts/remove-build-user.sh"
    skip_clean      = true
  }

  post-processor "manifest" {
    output     = "${path.root}/manifest.json"
    strip_path = true
    custom_data = {
      template_name = local.template_name
      vm_id         = var.vm_id
      iso           = var.iso_file
      distro        = "${var.distro}${var.distro_version}"
    }
  }
}
