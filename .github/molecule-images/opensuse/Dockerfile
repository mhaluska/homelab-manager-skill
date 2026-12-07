# Molecule test image (.github/workflows/molecule.yml): openSUSE Leap with systemd as PID 1 and Python for Ansible.
# The stock image has neither. Leap 16: 15.6 is end of life and zypper hung on its mirrors.
FROM opensuse/leap:16.0
ENV container=docker
RUN zypper --non-interactive install --no-recommends systemd python3 sudo \
 && zypper --non-interactive clean --all
CMD ["/usr/lib/systemd/systemd"]
