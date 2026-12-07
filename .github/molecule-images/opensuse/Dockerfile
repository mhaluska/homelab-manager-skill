# Molecule test image (.github/workflows/molecule.yml): openSUSE Leap with systemd as PID 1 and a Python that
# ansible-core supports (Leap's python3 is 3.6; interpreter discovery picks python3.11). The stock image has neither.
FROM opensuse/leap:15.6
ENV container=docker
RUN zypper --non-interactive install --no-recommends systemd systemd-sysvinit python311 sudo \
 && zypper --non-interactive clean --all
CMD ["/usr/lib/systemd/systemd"]
