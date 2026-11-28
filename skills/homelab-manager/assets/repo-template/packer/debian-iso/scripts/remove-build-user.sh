#!/usr/bin/env bash
# Last provisioner: remove the temporary build user and its build-only sudo/SSH access. Runs over the build user's
# own SSH session (still open), so userdel needs -f.
set -euxo pipefail
rm -f /etc/sudoers.d/99-packer-build /etc/ssh/sshd_config.d/00-packer-build.conf
# cleanup.sh already removed the host keys (clones make their own) and sshd -t needs one ("no hostkeys
# available"): test with a throwaway key that is deleted again
hk=$(mktemp -u /tmp/hm-hostkey.XXXXXX)
ssh-keygen -q -t ed25519 -N '' -f "$hk"
sshd -t -h "$hk"
rm -f "$hk" "$hk.pub"
userdel -f -r packer 2>/dev/null || userdel -f packer
if getent passwd packer; then echo "build user still present" >&2; exit 1; fi
sync
