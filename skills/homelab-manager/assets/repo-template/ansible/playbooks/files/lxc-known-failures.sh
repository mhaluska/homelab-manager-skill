#!/bin/sh
# Units that fail on every boot of an LXC container whatever the host does, leaving systemd "degraded" so that real
# failures don't stand out (GitHub issue #285). Run inside the container:
#   lxc-known-failures.sh check   read-only: one line per failed unit it knows, <action> TAB <unit> TAB <why>:
#                                 mask (safe to mask) or node (the Proxmox node has to do something first)
#   lxc-known-failures.sh fix     the same, and masks (and resets) the "mask" ones: masked TAB <unit> TAB <why>
# Used by lxc-baseline.yml (new containers), dist-upgrade-el.yml (el_cleanup=true) and patch-linux.yml
# (-e lxc_mask_known=true). Outside a container, or with nothing failed, it prints nothing.
mode=${1:-check}
root=${HM_LXC_ROOT:-}   # tests: a directory standing in for / (proc/self/uid_map, sys/module)
[ "$(systemd-detect-virt -c 2>/dev/null)" = lxc ] || exit 0
# unprivileged: uid 0 inside isn't uid 0 outside
unpriv=0
awk 'NR == 1 && !($1 == 0 && $2 == 0) { u = 1 } END { exit !u }' "$root/proc/self/uid_map" 2>/dev/null && unpriv=1
tab=$(printf '\t')
systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{ print $1 }' | while read -r u; do
  case $u in
    sys-kernel-config.mount|sys-kernel-debug.mount|sys-kernel-tracing.mount)
      [ "$unpriv" = 1 ] && echo "mask${tab}$u${tab}an unprivileged container can't mount it" ;;
    var-lib-nfs-rpc_pipefs.mount)   # nfs-utils: rpc_pipefs can't be mounted unprivileged (GitHub issue #266)
      [ "$unpriv" = 1 ] && echo "mask${tab}$u${tab}an unprivileged container can't mount rpc_pipefs (mount NFS on the node and bind-mount it)" ;;
    chronyd.service)   # adjtimex needs CAP_SYS_TIME, which a container lacks: the node keeps the time (GitHub issue #266)
      if [ "$unpriv" = 1 ] || journalctl -b --no-pager -o cat -u chronyd.service 2>/dev/null | grep -q 'adjtimex.*not permitted'; then
        echo "mask${tab}$u${tab}a container can't set the clock (no CAP_SYS_TIME); the Proxmox node keeps the time"
      fi ;;
    auth-rpcgss-module.service)   # ExecStart=modprobe -q auth_rpcgss (with /etc/krb5.keytab): no modprobe in a container
      if [ -d "$root/sys/module/auth_rpcgss" ]; then
        echo "mask${tab}$u${tab}the node has auth_rpcgss loaded; a container can't load modules"
      else
        echo "node${tab}$u${tab}load auth_rpcgss on the Proxmox node for NFS with Kerberos (/etc/modules-load.d/), then mask it here"
      fi ;;
  esac
done | while IFS="$tab" read -r action u why; do
  if [ "$mode" = fix ] && [ "$action" = mask ]; then
    systemctl mask "$u" >/dev/null 2>&1 && systemctl reset-failed "$u" 2>/dev/null && action=masked
  fi
  printf '%s\t%s\t%s\n' "$action" "$u" "$why"
done
exit 0
