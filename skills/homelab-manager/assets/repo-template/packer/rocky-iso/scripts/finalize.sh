#!/usr/bin/env bash
# Make the ISO-installed Rocky system behave like a cloud-image template before cleanup.sh.
# - check the LVM layout (VG HM_VG: LV root, LV swap, exact sizes; anaconda sizes in MiB, so no correction)
# - PV grows with a bigger disk on clones, the root LV does not (homelab-grow-pv.service)
# - cloud-init on again, for Proxmox's NoCloud drive; no build network left behind
# HM_VG, HM_ROOT_LV_MIB and HM_SWAP_LV_MIB come from the Packer variables.
set -euxo pipefail

lv_mib() { lvs --noheadings --units m --nosuffix -o lv_size "${HM_VG}/$1" | tr -d ' ' | cut -d. -f1; }
vgs "${HM_VG}"
lvs "${HM_VG}"
findmnt -no SOURCE / | grep -qx "/dev/mapper/${HM_VG}-root"
if [ "$(lv_mib root)" != "${HM_ROOT_LV_MIB}" ] || [ "$(lv_mib swap)" != "${HM_SWAP_LV_MIB}" ]; then
  echo "LV sizes differ from root ${HM_ROOT_LV_MIB} MiB / swap ${HM_SWAP_LV_MIB} MiB" >&2; exit 1
fi
df -m /
swapon --show

# --- clones: grow the partition and the PV to the disk; the free space stays in the VG
cat > /usr/local/sbin/homelab-grow-pv <<EOF
#!/bin/sh
# homelab-infrastructure template: grow the LVM partition and PV of VG "${HM_VG}" to the end of the disk.
# The root LV keeps its size; new space stays free in the VG (lvextend -r -L ... ${HM_VG}/root when needed).
set -eu
pv=\$(pvs --noheadings -o pv_name --select vg_name=${HM_VG} | tr -d ' ' | head -n1)
[ -n "\$pv" ] || exit 0
disk="/dev/\$(lsblk -dno pkname "\$pv")"   # -d: without it the LVs inside the PV are listed too
part=\$(cat "/sys/class/block/\$(basename "\$(readlink -f "\$pv")")/partition")
growpart "\$disk" "\$part" || [ \$? -eq 1 ]   # 1 = NOCHANGE
pvresize "\$pv"
EOF
chmod 755 /usr/local/sbin/homelab-grow-pv
cat > /etc/systemd/system/homelab-grow-pv.service <<EOF
[Unit]
Description=Grow the LVM PV of VG ${HM_VG} to the disk size (homelab-infrastructure template)
DefaultDependencies=no
After=local-fs.target
Before=cloud-init.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/homelab-grow-pv

[Install]
WantedBy=multi-user.target
EOF
restorecon -v /usr/local/sbin/homelab-grow-pv /etc/systemd/system/homelab-grow-pv.service
systemctl enable homelab-grow-pv.service
# the script itself, on the template: must report NOCHANGE and succeed
/usr/local/sbin/homelab-grow-pv

# cloud-init: Proxmox's NoCloud drive; no growpart/resizefs of / (LVM, fixed root LV size)
cat > /etc/cloud/cloud.cfg.d/90-homelab-template.cfg <<'EOF'
# homelab-infrastructure template (Rocky boot ISO + LVM)
datasource_list: [ NoCloud, ConfigDrive, None ]
growpart:
  mode: "off"
resize_rootfs: false
EOF
rm -f /etc/cloud/cloud-init.disabled

# no build network on clones: cloud-init writes the NetworkManager config from the Proxmox settings
rm -f /etc/NetworkManager/system-connections/*.nmconnection /etc/sysconfig/network-scripts/ifcfg-e*
# a generic hostname until cloud-init sets the VM's
echo localhost > /etc/hostname
