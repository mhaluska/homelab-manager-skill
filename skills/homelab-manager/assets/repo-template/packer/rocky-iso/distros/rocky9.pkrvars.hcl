distro         = "rocky"
distro_version = "9"
# Pin a dated boot ISO (verify against the CHECKSUM file at build time). Packages come from the Rocky repos
# (rocky_mirror, kickstart url/repo), so the install is current even with an older ISO.
iso_file     = "Rocky-9.9-20261118.0-x86_64-boot.iso" # under <rocky_mirror>/<version>/isos/x86_64/
iso_checksum = "sha256:2fda244142dcf746dcbfb476acd66f3ca757081edfa560f907c125142c47617c"
