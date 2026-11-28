# Proxmox connection: PROXMOX_URL / PROXMOX_USERNAME / PROXMOX_TOKEN from with_secrets.py.
variable "insecure_skip_tls_verify" {
  type    = bool
  default = false
}

# --- distro (distros/*.pkrvars.hcl)
variable "distro" { type = string }         # rocky | debian | ubuntu
variable "distro_version" { type = string } # 9, 13, 2404, …
variable "ssh_username" { type = string }   # cloud image default user: rocky, debian, ubuntu

# --- site (site.pkrvars.hcl, or site-<name>.pkrvars.hcl with `site` in a repo with several sites: written by
# packer_vars.py from homelab.yaml, never by hand)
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
variable "bridge" { type = string }
variable "build_ip" {
  type        = string
  description = "Static CIDR for the build VM, e.g. 10.0.10.250/24 (cloud images have no guest agent to report a DHCP address)."
}
variable "build_gateway" { type = string }
variable "build_vlan" { # VLAN tag of the build VM's NIC on a VLAN-aware bridge; 0 = untagged
  type    = number
  default = 0
}
variable "build_dns" { # DNS server for the build VM (cloud-init); "" = the Proxmox host's resolv.conf
  type    = string
  default = ""
}
variable "cpu_type" { # x86-64-v3 or host for distros that need AVX2 (Rocky 10, RHEL 10)
  type    = string
  default = "x86-64-v2-AES"
}

# --- per build
variable "base_vm_id" { type = number }
variable "vm_id" { type = number }
variable "build_date" { type = string } # YYYYMMDD, part of the template name

# --- hardening (the defaults suit most homelabs; override with -var)
variable "sshd_hardening" {
  type        = bool
  default     = true
  description = "Key-only SSH: PasswordAuthentication no, PermitRootLogin prohibit-password (/etc/ssh/sshd_config.d/01-homelab.conf)."
}
variable "unattended_updates" {
  type        = string
  default     = "distro"
  description = "distro: leave the image as it comes (Ubuntu installs security updates, Debian and Rocky don't); security: install security updates automatically, no reboots; off: turn automatic updates off (patching through Ansible only)."
  validation {
    condition     = contains(["distro", "security", "off"], var.unattended_updates)
    error_message = "The unattended_updates variable must be distro, security or off."
  }
}

# --- root logins (templates.root_ssh_keys; the hash only from the keychain, never in a file)
variable "root_ssh_keys" {
  type        = list(string)
  default     = []
  description = "Public keys for root on VMs from the template: /etc/ssh/authorized_keys/root (cleanup.sh doesn't remove it) and cloud-init disable_root: false. Empty: root gets no keys."
}
variable "root_password_hash" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Root's console password as a crypt hash ($6$, $y$ or $2b$), from a keychain item with env PKR_VAR_root_password_hash (with_secrets.py). Empty: root stays locked. SSH stays key-only with sshd_hardening."
  validation {
    condition     = var.root_password_hash == "" || can(regex("^\\$(6|y|2b)\\$[^:[:space:]]+$", var.root_password_hash))
    error_message = "The root_password_hash must be a crypt hash ($6$, $y$ or $2b$), never the password itself."
  }
}

# --- site hook: scripts/site.d/*.sh run as root before cleanup.sh, in name order, with HM_BUILD, HM_DISTRO and
# these variables in their environment (site_env: non-secret settings for the scripts)
variable "site_env" {
  type    = map(string)
  default = {}
}
