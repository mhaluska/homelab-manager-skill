# Rocky Linux template installed from the boot ISO with a kickstart, on LVM (references/templates.md "ISO builds").
# Proxmox connection: PROXMOX_URL / PROXMOX_USERNAME / PROXMOX_TOKEN from with_secrets.py.
variable "insecure_skip_tls_verify" {
  type    = bool
  default = false
}

# --- ISO (distros/*.pkrvars.hcl)
variable "distro" { type = string }         # rocky
variable "distro_version" { type = string } # 9, 10
variable "iso_file" { type = string }       # dated boot ISO, under <rocky_mirror>/<version>/isos/x86_64/
variable "iso_checksum" { type = string }   # "sha256:<hex>" from the official CHECKSUM file (mirror-independent)
variable "boot_menu" {
  type    = string
  default = "isolinux" # Rocky 9: isolinux menu (BIOS); Rocky 10: GRUB menu (BIOS)
  validation {
    condition     = contains(["isolinux", "grub"], var.boot_menu)
    error_message = "The boot_menu variable must be isolinux or grub."
  }
}
variable "iso_label" {
  type    = string
  default = "" # grub only: the ISO's volume label, e.g. Rocky-10-3-x86_64-dvd (inst.stage2=hd:LABEL=...)
}

# --- site (site.pkrvars.hcl or site-<name>.pkrvars.hcl, written by packer_vars.py from homelab.yaml)
variable "site" {
  type    = string
  default = ""
}
variable "proxmox_site" { # set by with_secrets.py: the site of the Proxmox token
  type    = string
  default = ""
}
variable "node" { type = string }
variable "storage" { type = string }
variable "iso_storage" { # file storage with iso content; Proxmox downloads the ISO itself (download-url)
  type    = string
  default = "local"
}
variable "bridge" { type = string }
variable "build_ip" { type = string } # CIDR, e.g. 10.0.10.250/24
variable "build_gateway" { type = string }
variable "build_vlan" { # VLAN tag of the build VM's NIC on a VLAN-aware bridge; 0 = untagged
  type    = number
  default = 0
}
variable "build_dns" { # the installer resolves the mirror with it
  type = string
  validation {
    condition     = can(regex("^[0-9a-fA-F.:]+$", var.build_dns))
    error_message = "The build_dns must be a DNS server address: set templates.build_network.dns and run packer_vars.py."
  }
}
variable "cpu_type" {
  type    = string
  default = "x86-64-v2-AES"
}
variable "rocky_mirror" { # boot ISO and install packages (kickstart url/repo); the template keeps Rocky's repo files
  type    = string
  default = "https://dl.rockylinux.org/pub/rocky"
  validation {
    condition     = can(regex("^https?://[^/[:space:]]+[^[:space:]]*[^/]$", var.rocky_mirror))
    error_message = "The rocky_mirror must be an http(s) URL without a trailing slash."
  }
}
variable "timezone" {
  type    = string
  default = "Etc/UTC"
}
variable "sshd_hardening" {
  type    = bool
  default = true
}
variable "unattended_updates" {
  type    = string
  default = "distro"
  validation {
    condition     = contains(["distro", "security", "off"], var.unattended_updates)
    error_message = "The unattended_updates variable must be distro, security or off."
  }
}
variable "root_ssh_keys" {
  type    = list(string)
  default = []
}
variable "root_password_hash" { # crypt hash from the keychain (PKR_VAR_root_password_hash); empty: root locked
  type      = string
  default   = ""
  sensitive = true
  validation {
    condition     = var.root_password_hash == "" || can(regex("^\\$(6|y|2b)\\$[^:[:space:]]+$", var.root_password_hash))
    error_message = "The root_password_hash must be a crypt hash ($6$, $y$ or $2b$), never the password itself."
  }
}
variable "site_env" { # non-secret settings for the site hook (../linux/scripts/site.d)
  type    = map(string)
  default = {}
}

# --- per build
variable "vm_id" { type = number }
variable "build_date" { type = string } # YYYYMMDD, part of the template name

# --- disk layout (templates.lvm): GPT, BIOS boot, /boot (xfs), LVM PV with VG vg_name: LV root, LV swap. Fixed LV
# sizes; the rest of the disk stays free in the VG (clones: the PV grows with the disk, the root LV does not).
variable "disk_gib" {
  type    = number
  default = 25
}
variable "root_lv_mib" {
  type    = number
  default = 10240
}
variable "swap_lv_mib" {
  type    = number
  default = 2048
}
variable "vg_name" {
  type    = string
  default = "rhel"
}
variable "boot_mib" {
  type    = number
  default = 1024 # room for 3 kernels (dnf installonly_limit) and the rescue image
}
variable "root_fs" {
  type    = string
  default = "xfs" # the RHEL default
  validation {
    condition     = contains(["ext4", "xfs"], var.root_fs)
    error_message = "The root_fs must be ext4 or xfs."
  }
}
variable "disk_cache" { # Proxmox's default: none
  type    = string
  default = "none"
}
