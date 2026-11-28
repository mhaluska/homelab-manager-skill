locals {
  template_name = "tpl-${var.distro}${var.distro_version}-${var.build_date}"
  # A site file (site-<name>.pkrvars.hcl) sets `site`; with_secrets.py sets proxmox_site from the token's site.
  # Another site's token fails here ("Error in function call", regex) before anything is cloned.
  site_note = var.site == "" ? "" : " Site ${regex("^${var.site}$", var.proxmox_site)}."
  # site hook (scripts/site.d/*.sh), then cleanup.sh: one provisioner, never an empty script list
  site_scripts = [for f in sort(fileset("${path.root}/scripts/site.d", "*.sh")) : "${path.root}/scripts/site.d/${f}"]
}

source "proxmox-clone" "linux" {
  insecure_skip_tls_verify = var.insecure_skip_tls_verify
  node                     = var.node
  clone_vm_id              = var.base_vm_id
  full_clone               = true
  vm_id                    = var.vm_id
  vm_name                  = local.template_name
  template_name            = local.template_name
  template_description     = "Built by Packer from base VMID ${var.base_vm_id} on ${var.build_date}. homelab-infrastructure/packer/linux${local.site_note}"
  tags                     = "template;${var.distro}"

  cores           = 2
  memory          = 2048
  cpu_type        = var.cpu_type
  scsi_controller = "virtio-scsi-single"
  qemu_agent      = true
  os              = "l26"

  network_adapters {
    bridge   = var.bridge
    model    = "virtio"
    vlan_tag = var.build_vlan == 0 ? "" : "${var.build_vlan}"
  }

  cloud_init              = true
  cloud_init_storage_pool = var.storage
  nameserver              = var.build_dns
  ipconfig {
    ip      = var.build_ip
    gateway = var.build_gateway
  }

  # Packer generates a temporary key pair and injects it via cloud-init.
  ssh_username = var.ssh_username
  ssh_host     = split("/", var.build_ip)[0]
  ssh_timeout  = "15m"
  task_timeout = "10m"
}

build {
  sources = ["source.proxmox-clone.linux"]

  provisioner "shell" {
    execute_command = "chmod +x {{ .Path }}; sudo env {{ .Vars }} {{ .Path }}"
    script          = "${path.root}/scripts/provision.sh"
    env = {
      HM_SSHD_HARDENING     = var.sshd_hardening ? "1" : "0"
      HM_UNATTENDED_UPDATES = var.unattended_updates
      HM_ROOT_SSH_KEYS      = base64encode(join("\n", var.root_ssh_keys))
      HM_ROOT_PASSWORD_HASH = var.root_password_hash
    }
  }

  provisioner "shell" {
    execute_command = "chmod +x {{ .Path }}; sudo env {{ .Vars }} {{ .Path }}"
    scripts         = concat(local.site_scripts, ["${path.root}/scripts/cleanup.sh"])
    env             = merge(var.site_env, { HM_BUILD = "linux", HM_DISTRO = "${var.distro}${var.distro_version}" })
  }

  post-processor "manifest" {
    output     = "${path.root}/manifest.json"
    strip_path = true
    custom_data = {
      template_name = local.template_name
      vm_id         = var.vm_id
      base_vm_id    = var.base_vm_id
      distro        = "${var.distro}${var.distro_version}"
    }
  }
}
