# Debian template installed from the netinst ISO with a preseed, on LVM (references/templates.md "ISO builds").
# Proxmox connection: PROXMOX_URL / PROXMOX_USERNAME / PROXMOX_TOKEN from with_secrets.py.
variable "insecure_skip_tls_verify" {
  type    = bool
  default = false
}

# --- ISO (distros/*.pkrvars.hcl)
variable "distro" { type = string }         # debian
variable "distro_version" { type = string } # 13
variable "iso_url" { type = string }        # a pinned point release, never "current"
variable "iso_checksum" { type = string }   # "sha512:<hex>" from the release's SHA512SUMS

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
variable "debian_mirror" { # packages during the install; the template keeps deb.debian.org in its sources
  type    = string
  default = "http://deb.debian.org/debian"
  validation {
    condition     = can(regex("^https?://[^/[:space:]]+/[^[:space:]]*[^/]$", var.debian_mirror))
    error_message = "The debian_mirror must be an http(s) URL with a path and without a trailing slash."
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

# --- disk layout (templates.lvm): GPT, BIOS boot, /boot (ext4), LVM PV with VG vg_name: LV root, LV swap. Fixed LV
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
  default = "debian"
}
variable "root_fs" {
  type    = string
  default = "ext4"
  validation {
    condition     = contains(["ext4", "xfs"], var.root_fs)
    error_message = "The root_fs must be ext4 or xfs."
  }
}
variable "disk_cache" { # Proxmox's default: none
  type    = string
  default = "none"
}
