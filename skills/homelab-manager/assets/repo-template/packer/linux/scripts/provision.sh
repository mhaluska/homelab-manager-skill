#!/usr/bin/env bash
# Runs inside the build VM: guest agent, cloud-init, updates, SSH hardening, automatic updates, root logins.
# From the Packer variables: HM_SSHD_HARDENING (1/0), HM_UNATTENDED_UPDATES (distro|security|off),
# HM_ROOT_SSH_KEYS (base64 of one public key per line; empty = none), HM_ROOT_PASSWORD_HASH (crypt hash or empty).
set -euo pipefail

# Root's console password, before tracing is on: the hash never lands in the build log, and chpasswd -e keeps it
# off the command line. Empty: root stays as the image has it (locked).
case "${HM_ROOT_PASSWORD_HASH:-}" in
  '') ;;
  '$6$'?*|'$y$'?*|'$2b$'?*) printf 'root:%s\n' "$HM_ROOT_PASSWORD_HASH" | chpasswd -e; passwd -S root || true ;;
  *) echo "HM_ROOT_PASSWORD_HASH is not a crypt hash" >&2; exit 1 ;;
esac
unset HM_ROOT_PASSWORD_HASH
set -x

cloud-init status --wait || true
. /etc/os-release
case "$ID" in
  rocky|almalinux|rhel|centos)
    dnf -y upgrade
    dnf -y install qemu-guest-agent cloud-init cloud-utils-growpart python3 dnf-utils
    ;;
  debian|ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get -y -o Dpkg::Options::=--force-confold dist-upgrade
    apt-get -y install qemu-guest-agent cloud-init cloud-guest-utils python3 needrestart
    ;;
  *) echo "unsupported distro $ID" >&2; exit 1 ;;
esac
systemctl enable qemu-guest-agent

if [ "${HM_SSHD_HARDENING:-1}" = 1 ]; then
  # sshd takes the first value it reads: 01- comes before the image's and cloud-init's 50-*.conf
  install -d -m 755 /etc/ssh/sshd_config.d
  cat > /etc/ssh/sshd_config.d/01-homelab.conf <<'EOF'
# homelab-infrastructure template: key-only logins (Packer variable sshd_hardening)
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
  chmod 644 /etc/ssh/sshd_config.d/01-homelab.conf
  grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config \
    || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  sshd -t
fi

case "${HM_UNATTENDED_UPDATES:-distro}:$ID" in
  security:rocky|security:almalinux|security:rhel|security:centos)
    dnf -y install dnf-automatic
    sed -i -e 's/^upgrade_type *=.*/upgrade_type = security/' -e 's/^apply_updates *=.*/apply_updates = yes/' \
      /etc/dnf/automatic.conf
    systemctl enable dnf-automatic.timer
    ;;
  security:debian|security:ubuntu)
    apt-get -y install unattended-upgrades
    printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' \
      > /etc/apt/apt.conf.d/20auto-upgrades
    ;;
  off:rocky|off:almalinux|off:rhel|off:centos)
    systemctl disable dnf-automatic.timer dnf-automatic-install.timer 2>/dev/null || true
    ;;
  off:debian|off:ubuntu)
    printf 'APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "0";\n' \
      > /etc/apt/apt.conf.d/20auto-upgrades
    ;;
esac

# Root logins by key (templates.root_ssh_keys). The keys live in /etc/ssh/authorized_keys/root: cleanup.sh deletes
# every ~/.ssh/authorized_keys, and cloud-init doesn't touch a file outside the home directory. Images ship
# cloud-init's disable_root: true, which puts a "Please login as ..." forced command in front of root's keys.
keys=$(printf '%s' "${HM_ROOT_SSH_KEYS:-}" | base64 -d | grep -E '^[[:space:]]*[a-z]' || true)
if [ -n "$keys" ]; then
  install -d -m 755 /etc/ssh/authorized_keys
  printf '%s\n' "$keys" > /etc/ssh/authorized_keys/root
  chown root:root /etc/ssh/authorized_keys/root
  chmod 644 /etc/ssh/authorized_keys/root
  # sshd takes the first value it reads: 00- comes before 01-homelab.conf, the image's and cloud-init's
  # 50-*.conf and the main sshd_config
  install -d -m 755 /etc/ssh/sshd_config.d
  cat > /etc/ssh/sshd_config.d/00-homelab-keys.conf <<'EOF'
# homelab-infrastructure template: central keys first (root's live there), then the user's own file
AuthorizedKeysFile /etc/ssh/authorized_keys/%u .ssh/authorized_keys
EOF
  chmod 644 /etc/ssh/sshd_config.d/00-homelab-keys.conf
  grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config \
    || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  install -d -m 755 /etc/cloud/cloud.cfg.d
  cat > /etc/cloud/cloud.cfg.d/99-homelab-root.cfg <<'EOF'
# homelab-infrastructure template: root logins by SSH key stay allowed (templates.root_ssh_keys)
disable_root: false
EOF
  if command -v restorecon >/dev/null 2>&1; then
    restorecon -RF /etc/ssh/authorized_keys /etc/ssh/sshd_config.d /etc/cloud/cloud.cfg.d || true
  fi
  sshd -t
fi
