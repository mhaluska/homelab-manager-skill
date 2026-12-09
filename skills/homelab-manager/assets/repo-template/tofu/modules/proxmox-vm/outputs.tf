output "vm_id" { value = proxmox_virtual_environment_vm.this.vm_id }
output "name" { value = proxmox_virtual_environment_vm.this.name }
output "node" { value = proxmox_virtual_environment_vm.this.node_name }
output "ipv4" {
  description = "Static address of the first NIC, else of the first extra NIC with one, else the first address reported by the guest agent that is neither loopback (127.*) nor link-local (169.254.*)."
  value = var.ipv4_address != "dhcp" ? split("/", var.ipv4_address)[0] : try(
    [for n in var.extra_nics : split("/", n.ipv4_address)[0] if n.ipv4_address != null && n.ipv4_address != "dhcp"][0],
    [for ip in flatten(proxmox_virtual_environment_vm.this.ipv4_addresses) : ip if !startswith(ip, "127.") && !startswith(ip, "169.254.")][0], null
  )
}
