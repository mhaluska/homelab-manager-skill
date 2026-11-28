#!/usr/bin/env bash
# Runs inside a new LXC container: lxc-baseline.yml sends it to `pct exec <vmid> -- /bin/bash -s` on stdin, after
# the settings (GitHub issue #191). The same state as a VM from the templates (packer/linux/scripts/provision.sh),
# without what a container doesn't have (guest agent, cloud-init):
#   HM_ADMIN_USER          defaults.admin_user: created with HM_ADMIN_KEYS and passwordless sudo (empty: none)
#   HM_ADMIN_KEYS          base64 of one public key per line (defaults.ssh_public_keys)
#   HM_ROOT_SSH_KEYS       base64 of one public key per line (templates.root_ssh_keys; empty = none)
#   HM_SSHD_HARDENING      1/0 (templates.sshd_hardening)
#   HM_UNATTENDED_UPDATES  distro|security|off (templates.unattended_updates)
# Root's console password is set by the playbook on its own (no_log), never through this script.
# Safe to run again: it rewrites the same files and adds only what is missing.
set -euo pipefail
set -x

# A fresh container still runs its first-boot jobs: Proxmox's Debian/Ubuntu images regenerate the image's shared
# snakeoil key in a ConditionFirstBoot unit, and apt started now takes the debconf lock that job needs. Polled:
# systemd 239 (Rocky 8) has no `is-system-running --wait`.
for _ in $(seq 1 60); do
  case "$(systemctl is-system-running 2>/dev/null || true)" in
    initializing|starting) sleep 5 ;;
    *) break ;;
  esac
done

. /etc/os-release
case "$ID" in
  rocky|almalinux|rhel|centos)
    dnf -y upgrade
    # stock Rocky container images have no sshd at all
    dnf -y install openssh-server sudo python3 ca-certificates
    ;;
  debian|ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get -y -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef dist-upgrade
    apt-get -y install openssh-server sudo python3 ca-certificates
    ;;
  *) echo "unsupported distribution $ID: Debian, Ubuntu and the RHEL family only" >&2; exit 1 ;;
esac

# The unit is ConditionFirstBoot=yes: restarting it later does nothing, so run its command when it failed
if systemctl is-failed --quiet proxmox-regenerate-snakeoil.service 2>/dev/null; then
  make-ssl-cert generate-default-snakeoil --force-overwrite
  systemctl reset-failed proxmox-regenerate-snakeoil.service
fi

ssh-keygen -A
# Ubuntu 24.04 starts sshd through ssh.socket: /run/sshd exists only after the first connection, and `sshd -t`
# refuses to run without it
install -d -m 755 /run/sshd

keys() { printf '%s' "${1:-}" | base64 -d | grep -E '^[[:space:]]*[a-z]' || true; }

# The admin user, like cloud-init's default user on the VMs: keys only (locked password), sudo without one
if [ -n "${HM_ADMIN_USER:-}" ]; then
  if ! id "$HM_ADMIN_USER" >/dev/null 2>&1; then
    useradd -m -s /bin/bash "$HM_ADMIN_USER"
    passwd -l "$HM_ADMIN_USER"
  fi
  home=$(getent passwd "$HM_ADMIN_USER" | cut -d: -f6)
  admin_keys=$(keys "${HM_ADMIN_KEYS:-}")
  if [ -n "$admin_keys" ]; then
    install -d -m 700 -o "$HM_ADMIN_USER" -g "$(id -gn "$HM_ADMIN_USER")" "$home/.ssh"
    printf '%s\n' "$admin_keys" > "$home/.ssh/authorized_keys"
    chown "$HM_ADMIN_USER:$(id -gn "$HM_ADMIN_USER")" "$home/.ssh/authorized_keys"
    chmod 600 "$home/.ssh/authorized_keys"
  fi
  printf '# homelab-infrastructure: lxc-baseline.yml\n%s ALL=(ALL) NOPASSWD:ALL\n' "$HM_ADMIN_USER" \
    > "/etc/sudoers.d/90-homelab-$HM_ADMIN_USER"
  chmod 440 "/etc/sudoers.d/90-homelab-$HM_ADMIN_USER"
  visudo -cf "/etc/sudoers.d/90-homelab-$HM_ADMIN_USER"
fi

include_conf_d() {
  install -d -m 755 /etc/ssh/sshd_config.d
  grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config \
    || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
}

if [ "${HM_SSHD_HARDENING:-1}" = 1 ]; then
  # sshd takes the first value it reads: 01- comes before the image's 50-*.conf
  include_conf_d
  cat > /etc/ssh/sshd_config.d/01-homelab.conf <<'EOF'
# homelab-infrastructure template: key-only logins (templates.sshd_hardening)
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
  chmod 644 /etc/ssh/sshd_config.d/01-homelab.conf
fi

# Root logins by key (templates.root_ssh_keys), in the same place as on the VMs: /etc/ssh/authorized_keys/root.
# Proxmox's own root keys (the container's ssh-public-keys) stay in /root/.ssh/authorized_keys and keep working.
root_keys=$(keys "${HM_ROOT_SSH_KEYS:-}")
if [ -n "$root_keys" ]; then
  install -d -m 755 /etc/ssh/authorized_keys
  printf '%s\n' "$root_keys" > /etc/ssh/authorized_keys/root
  chown root:root /etc/ssh/authorized_keys/root
  chmod 644 /etc/ssh/authorized_keys/root
  include_conf_d
  cat > /etc/ssh/sshd_config.d/00-homelab-keys.conf <<'EOF'
# homelab-infrastructure template: central keys first (root's live there), then the user's own file
AuthorizedKeysFile /etc/ssh/authorized_keys/%u .ssh/authorized_keys
EOF
  chmod 644 /etc/ssh/sshd_config.d/00-homelab-keys.conf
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
    systemctl disable --now dnf-automatic.timer dnf-automatic-install.timer 2>/dev/null || true
    ;;
  off:debian|off:ubuntu)
    printf 'APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "0";\n' \
      > /etc/apt/apt.conf.d/20auto-upgrades
    ;;
esac

sshd -t
# sshd running and enabled: its socket where the image uses socket activation (Ubuntu 24.04)
if systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
  systemctl enable --now ssh.socket
  systemctl try-restart ssh.service
else
  unit=sshd; systemctl cat ssh.service >/dev/null 2>&1 && unit=ssh
  systemctl enable "$unit"
  systemctl restart "$unit"
fi
set +x
echo "lxc-baseline: $PRETTY_NAME, admin user ${HM_ADMIN_USER:-none}, root keys $(printf '%s\n' "$root_keys" | grep -c . || true), sshd hardening ${HM_SSHD_HARDENING:-1}, updates ${HM_UNATTENDED_UPDATES:-distro}"
