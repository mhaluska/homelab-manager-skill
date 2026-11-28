#!/usr/bin/env bash
# Make the ISO-installed Debian behave like a cloud-image template before cleanup.sh:
# - exact LVM layout (VG HM_VG: LV root HM_ROOT_LV_MIB, LV swap HM_SWAP_LV_MIB)
# - clones: the PV grows with a bigger disk, the root LV does not (homelab-grow-pv.service)
# - cloud-init on again, for Proxmox's NoCloud drive; no build network or build hostname left behind
set -euxo pipefail

# partman's recipe sizes are decimal MB and it hands the VG's leftover space to the LVs. So: swap first, recreated
# at exactly the target (it holds no data; same UUID, so fstab and the initramfs resume setting stay valid), which
# frees the space; then root grown online to exactly the target. A root larger than the target fails the build
# (ext4 and xfs can't shrink online).
lv_mib() { lvs --noheadings --units m --nosuffix -o lv_size "${HM_VG}/$1" | tr -d ' ' | cut -d. -f1; }
vgs "${HM_VG}"
lvs "${HM_VG}"
findmnt -no SOURCE / | grep -qx "/dev/mapper/${HM_VG}-root"

if [ "$(lv_mib swap)" != "${HM_SWAP_LV_MIB}" ]; then
  swap_uuid=$(blkid -s UUID -o value "/dev/${HM_VG}/swap")
  swapoff "/dev/${HM_VG}/swap"
  # --fs ignore: lvm2 >= 2.03.17 refuses to reduce an LV with a swap signature; it is off and recreated below
  lvresize -y -f --fs ignore -L "${HM_SWAP_LV_MIB}m" "${HM_VG}/swap" 2>/dev/null \
    || lvresize -y -f -L "${HM_SWAP_LV_MIB}m" "${HM_VG}/swap"
  mkswap -U "$swap_uuid" "/dev/${HM_VG}/swap"
  swapon "/dev/${HM_VG}/swap"
fi
root_mib=$(lv_mib root)
if [ "$root_mib" -gt "${HM_ROOT_LV_MIB}" ]; then
  echo "LV root is ${root_mib} MiB, larger than ${HM_ROOT_LV_MIB}" >&2; exit 1
elif [ "$root_mib" -lt "${HM_ROOT_LV_MIB}" ]; then
  lvextend -r -L "${HM_ROOT_LV_MIB}m" "${HM_VG}/root"
fi
[ "$(lv_mib root)" = "${HM_ROOT_LV_MIB}" ] && [ "$(lv_mib swap)" = "${HM_SWAP_LV_MIB}" ]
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
systemctl enable homelab-grow-pv.service
/usr/local/sbin/homelab-grow-pv   # on the template itself: NOCHANGE, and it must succeed

# cloud-init: Proxmox's NoCloud drive; no growpart/resizefs of / (LVM, fixed root LV size)
cat > /etc/cloud/cloud.cfg.d/90-homelab-template.cfg <<'EOF'
# homelab-infrastructure template (Debian netinst + LVM)
datasource_list: [ NoCloud, ConfigDrive, None ]
growpart:
  mode: "off"
resize_rootfs: false
EOF
rm -f /etc/cloud/cloud-init.disabled

# no build network on clones: cloud-init writes /etc/netplan/50-cloud-init.yaml from the Proxmox settings
# (00-installer-config.yaml: debian-installer writes the static build address there when netplan.io is installed)
rm -f /etc/netplan/90-packer-build.yaml /etc/netplan/00-installer-config.yaml
echo localhost > /etc/hostname   # until cloud-init sets the VM's
sed -i "/[[:space:]]${HM_HOSTNAME}\([[:space:]]\|\$\)/d" /etc/hosts
sed -i '/^deb cdrom:/d' /etc/apt/sources.list 2>/dev/null || true   # no install CD in the APT sources
