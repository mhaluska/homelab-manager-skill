# Molecule test image (.github/workflows/molecule.yml): Arch Linux with Python for Ansible and systemd as PID 1.
# The stock image has no Python and runs a shell that exits at once. --disable-sandbox: pacman 7 cannot set up its
# download sandbox in some container builds (seccomp error 22).
FROM archlinux:latest
ENV container=docker
RUN pacman -Syu --noconfirm --disable-sandbox python sudo \
 && pacman -Scc --noconfirm
CMD ["/usr/lib/systemd/systemd"]
