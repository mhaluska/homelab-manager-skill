#!/bin/bash
# systemd units before and after a release upgrade (dist-upgrade-el.yml, dist-upgrade-debian.yml,
# dist-upgrade-ubuntu.yml; GitHub issue #266): a unit the upgrade left disabled or stopped is not failed, and has no
# port when it is a timer, a worker or an agent.
#   units-state.sh snapshot FILE            the units and the units behind the listening ports, to FILE:
#                                           unit <name> <unit file state> <active> <sub>
#                                           port <proto> <address:port> <unit>
#   units-state.sh compare FILE WAIT IGNORE  FILE against now; units active before and still activating are awaited up
#                                           to WAIT seconds. IGNORE: shell patterns (space-separated) left out.
#                                           nobefore (no FILE), else per unit:
#                                           disabled <name> <state now> <active now> (enabled before; wasactive when it ran)
#                                           masked <name> <active now> [wasactive]
#                                           stopped <name> <active now>/<sub now> (active before, not static,
#                                           still enabled)
#                                           starting <name> (active before, still activating after WAIT)
#                                           renamed <name> <unit now> <its state> <its active> (an alias of another now)
#                                           gone <name> [wasactive] (enabled before, no unit file now)
#                                           new <name> (enabled now, not before)
#                                           portgone <proto> <address:port> <unit> (a port from before not listening)
#   units-state.sh restore UNIT…            systemctl enable --now each, then active within 60 s:
#                                           restored <name> | notrestored <name> <active state>
# Units of the types service, socket, timer, path and mount. Instances (getty@tty1) are only in list-units: their
# state comes from systemctl is-enabled. Mounts and instances without a unit file (docker's, user@0) count only
# when they were enabled. Read-only but restore.
set -u
T=service,socket,timer,path,mount

units() {
  { systemctl list-unit-files --no-legend --plain --type=$T 2>/dev/null | awk '{ print "f", $1, $2 }'
    systemctl list-units --all --no-legend --plain --type=$T 2>/dev/null | awk '{ print "u", $1, $2, $3, $4 }'
  } | awk '
    $2 ~ /@\./ { next }                                   # a template, never active itself
    $1 == "f" { st[$2] = $3; seen[$2] = 1; next }
    $1 == "u" && $3 != "not-found" { act[$2] = $4; sb[$2] = $5; seen[$2] = 1 }
    END { for (n in seen) print n, (n in st ? st[n] : "-"), (n in act ? act[n] : "inactive"), (n in sb ? sb[n] : "dead") }' |
  sort | while read -r n s a b; do
    if [ "$s" = - ] && [ "${n#*@}" != "$n" ]; then s=$(systemctl is-enabled "$n" 2>/dev/null | head -n 1); fi
    printf 'unit %s %s %s %s\n' "$n" "${s:--}" "$a" "$b"
  done
}

ports() {
  ss -Htlnup 2>/dev/null | awk '{ p = $5; sub(/.*:/, "", p); if ($1 == "udp" && p + 0 >= 32768) next;
    pid = $7; if (!sub(/.*pid=/, "", pid)) next; sub(/[^0-9].*/, "", pid); print $1, $5, pid }' |
  while read -r proto addr pid; do
    u=$(ps -o unit= -p "$pid" 2>/dev/null | awk '{ print $1 }')
    case $u in *.service|*.socket) printf 'port %s %s %s\n' "$proto" "$addr" "$u" ;; esac
  done | sort -u
}

ignored() {   # NAME: one of IGNORE's patterns matches
  local g
  for g in $IGNORE; do
    # shellcheck disable=SC2254
    case $1 in $g) return 0 ;; esac
  done
  return 1
}

compare() {
  [ -s "$1" ] || { echo nobefore; return 0; }
  local before=$1 end=$(( $(date +%s) + $2 )) t
  t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
  grep '^unit ' "$before" > "$t/b" || true
  while :; do
    units > "$t/n"
    # active before and activating now: still starting
    awk 'NR == FNR { if ($4 == "active") a[$2] = 1; next } a[$2] && ($4 == "activating" || $4 == "reloading")' \
      "$t/b" "$t/n" | grep -q . || break
    [ "$(date +%s)" -lt "$end" ] || break
    sleep 5
  done
  awk 'NR == FNR { s[$2] = $3; a[$2] = $4; next }
    { now[$2] = 1; ns[$2] = $3; na[$2] = $4; nb[$2] = $5 }
    END {
      for (u in s) {
        en = s[u] == "enabled" || s[u] == "enabled-runtime"; was = a[u] == "active" ? " wasactive" : ""
        if (!(u in now)) { if (en || was != "") print "missing", u, (en ? "enabled" : "-") was; continue }
        if (en && ns[u] == "disabled") { print "disabled", u, ns[u], na[u] was; continue }
        if (ns[u] == "masked" && s[u] != "masked") { print "masked", u, na[u] was; continue }
        if (a[u] == "active" && (na[u] == "activating" || na[u] == "reloading")) { print "starting", u; continue }
        # a static unit active before ran from a timer or a dependency (dnf-makecache, logrotate): not stopped
        if (a[u] == "active" && s[u] != "static" && (na[u] == "inactive" || na[u] == "failed")) print "stopped", u, na[u] "/" nb[u]
      }
      for (u in now) if ((ns[u] == "enabled" || ns[u] == "enabled-runtime") && !(s[u] == "enabled" || s[u] == "enabled-runtime")) print "new", u
    }' "$t/b" "$t/n" | sort |
  while read -r kind u rest; do
    set -f; ignored "$u" && { set +f; continue; }; set +f
    if [ "$kind" = missing ]; then
      # an alias of another unit now (mysqld → mariadb), or gone with its package
      id=$(systemctl show -p Id --value "$u" 2>/dev/null)
      if [ -n "$id" ] && [ "$id" != "$u" ] && [ "$(systemctl show -p LoadState --value "$id" 2>/dev/null)" = loaded ]; then
        echo "renamed $u $id $(systemctl is-enabled "$id" 2>/dev/null | head -n 1) $(systemctl is-active "$id" 2>/dev/null)"
      elif [ "${rest%% *}" = enabled ]; then
        echo "gone $u${rest#enabled}"
      fi
      continue
    fi
    echo "$kind $u${rest:+ $rest}"
  done > "$t/out"
  # the new name of a renamed unit is not new
  awk '$1 == "renamed" { r[$3] = 1 } { l[NR] = $0; k[NR] = $1; u[NR] = $2 }
       END { for (i = 1; i <= NR; i++) if (!(k[i] == "new" && r[u[i]])) print l[i] }' "$t/out" | sort
  ports | cut -d' ' -f2,3 > "$t/pn"
  grep '^port ' "$before" | while read -r _ proto addr u; do
    grep -qxF "$proto $addr" "$t/pn" || echo "portgone $proto $addr $u"
  done
}

restore() {
  local u end
  for u in "$@"; do systemctl enable --now "$u" >/dev/null 2>&1 || true; done
  end=$(( $(date +%s) + 60 ))
  while :; do
    case " $(systemctl is-active "$@" 2>/dev/null | tr '\n' ' ')" in *" activating "*) ;; *) break ;; esac
    [ "$(date +%s)" -lt "$end" ] || break
    sleep 5
  done
  for u in "$@"; do
    a=$(systemctl is-active "$u" 2>/dev/null)
    if [ "$a" = active ]; then echo "restored $u"; else echo "notrestored $u ${a:-unknown}"; fi
  done
}

case ${1:-} in
  snapshot) [ $# -eq 2 ] || exit 2
            { units; ports; } > "$2.tmp" && mv "$2.tmp" "$2" && chmod 600 "$2" ;;
  compare)  [ $# -eq 4 ] || exit 2; IGNORE=$4; compare "$2" "$3" ;;
  restore)  shift; [ $# -gt 0 ] || exit 0; restore "$@" ;;
  *) echo "usage: $0 snapshot FILE | compare FILE WAIT IGNORE | restore UNIT…" >&2; exit 2 ;;
esac
