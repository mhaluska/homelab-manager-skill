distro         = "rocky"
distro_version = "10"
# Pin a dated boot ISO (verify against the CHECKSUM file at build time). Packages come from the Rocky repos
# (rocky_mirror, kickstart url/repo), so the install is current even with an older ISO.
iso_file     = "Rocky-10.3-20261112.0-x86_64-boot.iso" # under <rocky_mirror>/<version>/isos/x86_64/
iso_checksum = "sha256:3018fdb8c0a648dbf3e13798b9afadae4f739b79d817b05d20277cfcb2dd7ada"
boot_menu    = "grub"
iso_label    = "Rocky-10-3-x86_64-dvd" # from the ISO's boot/grub2/grub.cfg (inst.stage2=hd:LABEL=...)
# Rocky 10 needs x86-64-v3 (AVX2): the node's CPU must have it. templates.cpu_type (site file) overrides this.
cpu_type = "x86-64-v3"
