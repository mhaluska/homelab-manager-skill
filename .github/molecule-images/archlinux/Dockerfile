# Molecule test image (.github/workflows/molecule.yml): Arch Linux with Python for Ansible and systemd as PID 1.
# The stock image has no Python and runs a shell that exits at once. DisableSandbox: pacman 7 cannot set up its
# download sandbox in some containers (seccomp error 22), also when the roles install packages. The image leaves out
# locale data (NoExtract), which a real install has: glibc is installed again with it, so locale-gen works.
FROM archlinux:latest
ENV container=docker
RUN sed -i -e '/^NoExtract/d' -e 's/^\[options\]$/[options]\nDisableSandbox/' /etc/pacman.conf \
 && pacman -Syu --noconfirm python sudo \
 && pacman -S --noconfirm glibc \
 && pacman -Scc --noconfirm
CMD ["/usr/lib/systemd/systemd"]
