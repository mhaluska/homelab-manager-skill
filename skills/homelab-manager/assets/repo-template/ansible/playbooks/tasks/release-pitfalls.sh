#!/bin/sh
# Known pitfalls of a Debian release upgrade, kept as data, for dist-upgrade-debian.yml (GitHub issues #263, #265).
# POSIX sh and awk (mawk, BSD awk).
#
#   release-pitfalls.sh check RELEASE           one finding per line: <id> TAB <needs> TAB <what, and how it's fixed>
#   release-pitfalls.sh fix RELEASE [REMOVE]    fixes what check finds; REMOVE: comma-separated packages the user
#                                               agreed to remove (-e remove_conflicting=…)
#   release-pitfalls.sh sysctl [KEY…]           "<key> = <value>" now, for KEYs or else every key set in
#                                               /etc/sysctl.conf and /etc/sysctl.d/*.conf (? when unreadable)
#
# needs: - (fix does it on its own, nothing is lost: the backup holds the original) or remove:<package> (the
# pre-flight refuses unless <package> is in remove_conflicting; fix removes it before the upgrade).
# A new pitfall: a row in the table, plus check_<id> and fix_<id> (dashes in <id> become underscores).
# HM_ROOT (default: empty, the real root) lets tests run it on a copy.
set -eu
R=${HM_ROOT:-}

# target release   pitfall
table='
trixie             sysctl-conf
trixie             compose-conflict
'

# trixie: procps drops /etc/sysctl.conf (an obsolete conffile; a modified one becomes sysctl.conf.dpkg-bak) and
# systemd no longer reads it, so its settings (net.ipv4.ip_forward on a router or VPN gateway) are lost at reboot
sysctl_active() { [ -f "$R/etc/sysctl.conf" ] && grep -Ev '^[[:space:]]*([#;]|$)' "$R/etc/sysctl.conf" || true; }
check_sysctl_conf() {
  lines=$(sysctl_active)
  [ -n "$lines" ] || return 0
  keys=$(printf '%s\n' "$lines" | sed 's/[[:space:]]*=.*//; s/^[[:space:]]*-//' | tr '\n' ' ' | sed 's/ *$//; s/ /, /g')
  printf 'sysctl-conf\t-\t/etc/sysctl.conf sets %s, which %s no longer reads (procps drops the file): moved to /etc/sysctl.d/99-local.conf before the upgrade\n' "$keys" "$release"
}
fix_sysctl_conf() {
  lines=$(sysctl_active)
  [ -n "$lines" ] || return 0
  # (called from an || list: set -e doesn't stop here, so every step is checked)
  mkdir -p "$R/etc/sysctl.d" &&
  { printf '# Moved from /etc/sysctl.conf by homelab-manager before the upgrade to %s (GitHub issue #263).\n' "$release"
    printf '%s\n' "$lines"; } >> "$R/etc/sysctl.d/99-local.conf" &&
  awk '/^[ \t]*([#;]|$)/ { print; next } { print "#hm-moved to sysctl.d/99-local.conf: " $0 }' "$R/etc/sysctl.conf" \
    > "$R/etc/sysctl.conf.hm-new" &&
  cat "$R/etc/sysctl.conf.hm-new" > "$R/etc/sysctl.conf" && rm -f "$R/etc/sysctl.conf.hm-new" ||
    { echo "sysctl-conf: moving the settings failed" >&2; return 1; }
  echo "fixed sysctl-conf: /etc/sysctl.conf settings moved to /etc/sysctl.d/99-local.conf"
}

# trixie: Debian's docker-compose 2.x ships /usr/libexec/docker/cli-plugins/docker-compose, which Docker's
# docker-compose-plugin owns; dpkg refuses to unpack it and the upgrade stops half done (the simulation can't
# see file conflicts). `docker compose` from the plugin replaces the old command.
installed() { [ "$(dpkg-query -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null | cut -c1-2)" = ii ]; }
compose_callers() {   # units, cron jobs and scripts still calling docker-compose (not docker-compose.yml)
  for d in "$R/etc" "$R/usr/local/bin" "$R/usr/local/sbin" "$R/usr/local/lib/systemd" "$R/opt" "$R/var/spool/cron/crontabs"; do
    [ -d "$d" ] || continue
    find "$d" -maxdepth 6 -type f -size -1024k ! -name '*.dpkg-*' ! -path '*/apt/*' \
      -exec grep -IlE 'docker-compose([^-.[:alnum:]_]|$)' {} + 2>/dev/null || true
  done | sed "s|^$R||" | sort
}
check_compose_conflict() {
  installed docker-compose && installed docker-compose-plugin || return 0
  callers=$(compose_callers)
  n=$(printf '%s' "$callers" | grep -c . || true)
  shown=$(printf '%s\n' "$callers" | head -n 15 | tr '\n' ' ' | sed 's/ *$//; s/ /, /g')
  [ "$n" -gt 15 ] && shown="$shown and $((n - 15)) more"
  printf 'compose-conflict\tremove:docker-compose\tDebian'"'"'s docker-compose and Docker'"'"'s docker-compose-plugin are both installed: %s'"'"'s docker-compose conflicts with the plugin and dpkg would stop mid-upgrade. Refused unless -e remove_conflicting=docker-compose (removed before the upgrade; `docker compose` from the plugin replaces it). Still calling docker-compose: %s\n' \
    "$release" "${shown:-nothing found under /etc, /usr/local, /opt and crontabs}"
}
fix_compose_conflict() {
  installed docker-compose && installed docker-compose-plugin || return 0
  case ",$remove," in
    *,docker-compose,*)
      dpkg --remove docker-compose >/dev/null || { echo "compose-conflict: dpkg --remove docker-compose failed" >&2; return 1; }
      echo "fixed compose-conflict: docker-compose removed (docker compose from the plugin replaces it)" ;;
    *) echo "compose-conflict: docker-compose not in remove_conflicting, not removed" >&2; return 1 ;;
  esac
}

sysctl_values() {
  if [ $# -eq 0 ]; then
    set -- $(cat "$R/etc/sysctl.conf" "$R"/etc/sysctl.d/*.conf 2>/dev/null | grep -Ev '^[[:space:]]*([#;]|$)' \
             | sed 's/[[:space:]]*=.*//; s/^[[:space:]]*-//; s/^[[:space:]]*//' | grep -v '\*' | sort -u)
  fi
  for k in "$@"; do
    v=$(sysctl -n "$k" 2>/dev/null | tr -s ' \t' '  ' | sed 's/ *$//')
    printf '%s = %s\n' "$k" "${v:-?}"
  done
}

mode=${1:-}
case $mode in
  check|fix) [ $# -ge 2 ] || { echo "usage: $0 check|fix RELEASE [REMOVE] | sysctl [KEY…]" >&2; exit 2; }
             release=$2; remove=${3:-} ;;
  sysctl) shift; sysctl_values "$@"; exit 0 ;;
  *) echo "usage: $0 check|fix RELEASE [REMOVE] | sysctl [KEY…]" >&2; exit 2 ;;
esac
rc=0
for id in $(printf '%s\n' "$table" | awk -v r="$release" '$1 == r { print $2 }'); do
  fn=$(printf '%s' "$id" | tr - _)
  "${mode}_$fn" || rc=1
done
exit $rc
