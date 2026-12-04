#!/bin/sh
# Enterprise Linux release upgrade helper for dist-upgrade-el.yml (GitHub issue #266): Rocky Linux and AlmaLinux,
# 8 → 9. POSIX sh and awk. Read-only subcommands (the pre-flight, --check):
#
#   el-upgrade.sh modules                          enabled module streams: <name>:<stream> per line
#   el-upgrade.sh repos FROM                       enabled repositories: <id> TAB <kind> TAB <file> TAB <url>
#   el-upgrade.sh conflicts                        known file conflicts: python39 TAB <pkgs> TAB removable|needed by …,
#                                                  ebtables TAB iptables-ebtables
#   el-upgrade.sh vendor                           packages needing a library EL9 dropped: <pkg> TAB <lib> TAB <compat>
#   el-upgrade.sh piptools                         /usr/local/bin scripts run by python: <path> TAB <interpreter>
#   el-upgrade.sh keys FROM                        imported GPG keys: <nvr> TAB <flags> TAB <summary>
#   el-upgrade.sh dryrun FROM TO VENDOR DISABLE [test]
#                                                  dnf --assumeno distro-sync against the TO repositories only (temporary
#                                                  cache, deleted afterwards): result/modular/remove/problem lines; with
#                                                  test also downloads them and runs rpm --test for file conflicts
#   el-upgrade.sh leftovers FROM                   packages still built for FROM: <name> TAB <version-release.arch>
#   el-upgrade.sh removable FROM PATTERN…          installed FROM packages matching the patterns that rpm -e --test allows
#   el-upgrade.sh review SINCE                     *.rpmnew / *.rpmsave in /etc newer than the file SINCE
#
# Changing (the upgrade itself, after the snapshot):
#
#   el-upgrade.sh prepare FROM TO VENDOR DISABLE   module streams reset, the known conflicting packages removed, the
#                                                  release, repos and gpg-keys packages (and epel-release) swapped
#                                                  for TO, hard-coded third-party URLs rewritten, CRB enabled
#   el-upgrade.sh sync TO LOG [PKG…]               dnf distro-sync to TO (run in a transient systemd unit), then the
#                                                  compat packages PKG… and rpm --rebuilddb; output to LOG (truncated)
#   el-upgrade.sh leapp preupgrade|upgrade LOG     leapp in the transient unit (VMs: ELevate), output to LOG
#
# kind of a repository: os (the distribution's own), powertools (CRB on 9), epel, releasever (third-party, uses
# $releasever: works as is), hardcoded (third-party with el/8, rhel/8, RHEL_8, el8 … in its URL: rewritten),
# plain (third-party without a release in its URL: kept). DISABLE: comma-separated repository ids switched off
# (enabled=0, marked #hm-disabled) for the dry run and the upgrade, e.g. a third-party repository with no EL9 build.
# A rewritten file keeps its original next to it as <file>.hm-el<FROM> (not read by dnf). VENDOR: rocky|almalinux.
# HM_EL_ROOT (default /) lets tests run the file-based parts on a copy, with rpm, dnf and gpg stubbed in PATH.
set -eu
root=${HM_EL_ROOT:-}
repodir=$root/etc/yum.repos.d
mode=${1:-}
[ $# -gt 0 ] && shift

usage() { echo "usage: $0 modules|repos|conflicts|vendor|piptools|keys|dryrun|leftovers|removable|review|prepare|sync|leapp …" >&2; exit 2; }

# --- repository files ---------------------------------------------------------------------------------------------
owner() { rpm -qf --qf '%{NAME}\n' "$1" 2>/dev/null | head -n 1 || true; }

# the hard-coded release in a URL: /el/8/, /rhel/8/, /centos/8/, /RHEL_8/, /el8/ … (path segments only)
hard_re() { echo "/(el|EL|rhel|RHEL|centos|CentOS|redhat|RedHat)/$1(/|\$)|/(el|EL|rhel|RHEL)_$1(/|\$)|/(el|rhel|centos)$1(/|\$)"; }

rewrite_file() {   # FROM TO FILE: hard-coded release paths on URL lines move to TO
  sed -E \
    -e "/^[[:space:]]*(baseurl|mirrorlist|metalink|gpgkey)[[:space:]]*=|^[[:space:]]+[a-z]+:\\//{
          s#/(el|EL|rhel|RHEL|centos|CentOS|redhat|RedHat)/$1(/|\$)#/\\1/$2\\2#g
          s#/(el|EL|rhel|RHEL)_$1(/|\$)#/\\1_$2\\2#g
          s#/(el|rhel|centos)$1(/|\$)#/\\1$2\\2#g
        }" "$3"
}

disable_sections() {   # IDS(comma) FILE: enabled=0 in those sections
  awk -v ids=",$1," '
    function flush() { if (sec != "" && hit && !done) { print "#hm-disabled"; print "enabled=0" } }
    /^[ \t]*\[[^]]+\][ \t]*$/ {
      flush(); s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); sec = s; hit = index(ids, "," s ",") > 0; done = 0
      print; next }
    hit && /^[ \t]*enabled[ \t]*=[ \t]*0[ \t]*$/ { print; done = 1; next }
    hit && /^[ \t]*enabled[ \t]*=/ { print "#hm-disabled " $0; if (!done) { print "enabled=0"; done = 1 }; next }
    { print }
    END { flush() }' "$2"
}

enable_section() {   # ID FILE: enabled=1 in that section (CRB)
  awk -v id="$1" '
    function flush() { if (hit && !done) print "enabled=1" }
    /^[ \t]*\[[^]]+\][ \t]*$/ { flush(); s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); hit = (s == id); done = 0; print; next }
    hit && /^[ \t]*enabled[ \t]*=/ { if (!done) print "enabled=1"; done = 1; next }
    { print }
    END { flush() }' "$2"
}

# every enabled section: id TAB url (baseurl, else mirrorlist, else metalink)
sections() {
  awk '
    function flush() { if (id != "" && en) print id "\t" (base != "" ? base : (ml != "" ? ml : meta)) }
    /^[ \t]*[#;]/ { next }
    /^[ \t]*\[[^]]+\][ \t]*$/ { flush(); id = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", id); en = 1; base = ml = meta = ""; key = ""; next }
    /^[ \t]*[A-Za-z_]+[ \t]*=/ {
      k = $0; sub(/[ \t]*=.*/, "", k); gsub(/[ \t]/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v); key = k
      if (k == "enabled") en = (v ~ /^(1|yes|true|True|on)/)
      if (k == "baseurl") { split(v, a, /[ \t,]+/); base = a[1] }
      if (k == "mirrorlist") ml = v
      if (k == "metalink") meta = v
      next }
    /^[ \t]+[a-z]+:\// && key == "baseurl" && base == "" { v = $0; gsub(/^[ \t]+/, "", v); split(v, a, /[ \t,]+/); base = a[1] }
    END { flush() }' "$1"
}

file_kind() {   # FILE → os | epel | third
  case $(owner "$1") in
    rocky-repos|rocky-release|almalinux-repos|almalinux-release|centos-*) echo os ;;
    epel-release|epel-next-release) echo epel ;;
    *) case ${1##*/} in
         Rocky-*|rocky*|almalinux*|AlmaLinux*|CentOS-*) echo os ;;
         epel*) echo epel ;;
         *) echo third ;;
       esac ;;
  esac
}

repos() {   # FROM
  re=$(hard_re "$1")
  for f in "$repodir"/*.repo; do
    [ -f "$f" ] || continue
    fk=$(file_kind "$f")
    sections "$f" | while IFS="$(printf '\t')" read -r id url; do
      k=$fk
      if [ "$fk" = os ]; then
        case $id in powertools|PowerTools) k=powertools ;; esac
      elif [ "$fk" = third ]; then
        case $url in
          *'$releasever'*) k=releasever ;;
          *) if printf '%s\n' "$url" | grep -Eq "$re"; then k=hardcoded; else k=plain; fi ;;
        esac
      fi
      printf '%s\t%s\t%s\t%s\n' "$id" "$k" "${f#"$root"}" "$url"
    done
  done
}

vendor_urls() {   # VENDOR → name TAB baseurl lines of the TO repositories ($releasever, $basearch left to dnf)
  case $1 in
    rocky) b='https://dl.rockylinux.org/pub/rocky/$releasever' ;;
    almalinux) b='https://repo.almalinux.org/almalinux/$releasever' ;;
    *) echo "unknown vendor $1 (rocky, almalinux)" >&2; exit 2 ;;
  esac
  for r in BaseOS AppStream CRB; do printf 'hm-%s\t%s/%s/$basearch/os/\n' "$(echo $r | tr 'A-Z' 'a-z')" "$b" "$r"; done
}

has_epel() { for f in "$repodir"/*.repo; do [ -f "$f" ] && [ "$(file_kind "$f")" = epel ] && return 0; done; return 1; }

targetrepos() {   # FROM TO VENDOR DISABLE OUTDIR: the TO repositories, as the upgrade will see them
  mkdir -p "$5"
  {
    vendor_urls "$3" | while IFS="$(printf '\t')" read -r id url; do
      printf '[%s]\nname=%s (homelab-manager dry run)\nbaseurl=%s\nenabled=1\ngpgcheck=0\n\n' "$id" "$id" "$url"
    done
    if has_epel; then
      printf '[hm-epel]\nname=EPEL (homelab-manager dry run)\nbaseurl=%s\nenabled=1\ngpgcheck=0\n' \
        'https://dl.fedoraproject.org/pub/epel/$releasever/Everything/$basearch/'
    fi
  } > "$5/hm-el-target.repo"
  for f in "$repodir"/*.repo; do
    [ -f "$f" ] && [ "$(file_kind "$f")" = third ] || continue
    rewrite_file "$1" "$2" "$f" > "$5/${f##*/}.tmp"
    disable_sections "$4" "$5/${f##*/}.tmp" > "$5/${f##*/}"
    rm -f "$5/${f##*/}.tmp"
  done
}

# --- dnf output ---------------------------------------------------------------------------------------------------
parse_dnf() {   # the output of dnf --assumeno distro-sync → result/modular/remove/problem lines
  awk '
    /^Transaction Summary/ { ok = 1; sec = ""; next }
    /^Nothing to do/ { ok = 1 }
    /^Error:/ { err = 1 }
    err { if (n++ < 40) { l = $0; sub(/^[ \t]+/, "", l); if (l != "") print "problem\t" l }; next }
    /nothing provides module\(platform:el/ { modular++ }
    /^[A-Z][A-Za-z ]*:$/ { sec = $0; next }
    sec ~ /^Removing/ && /^ [^ ]/ { print "remove\t" $1 }
    END { print "modular\t" modular + 0; print "result\t" ((ok && !err) ? "ok" : "failed") }'
}

nevra_name() { awk '{ n = $0; sub(/\.[^.]*$/, "", n); sub(/-[^-]*$/, "", n); sub(/-[^-]*$/, "", n); print n }'; }

dryrun() {   # FROM TO VENDOR DISABLE [test]
  tmp=$(mktemp -d "${HM_EL_TMP:-/var/tmp}/hm-el-dryrun.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT INT TERM
  targetrepos "$1" "$2" "$3" "$4" "$tmp/repos.d"
  set -- "$@" ""
  test=$5
  set -- --releasever="$2" --setopt=reposdir="$tmp/repos.d" --setopt=cachedir="$tmp/cache" \
         --setopt=persistdir="$tmp/persist" --setopt=logdir="$tmp" --setopt=module_platform_id="platform:el$2" \
         --exclude='iptables-legacy*' --nogpgcheck --noplugins --allowerasing
  LC_ALL=C dnf "$@" --assumeno distro-sync > "$tmp/out" 2>&1 || true
  parse_dnf < "$tmp/out" | tee "$tmp/parsed"
  grep -q '^result	ok' "$tmp/parsed" && [ "$test" = test ] || return 0
  # file conflicts show only at the transaction test: download the set, then rpm --test (nothing installed)
  if ! LC_ALL=C dnf "$@" -y --downloadonly --downloaddir="$tmp/rpms" distro-sync > "$tmp/dl" 2>&1; then
    printf 'download\tfailed\t%s\n' "$(grep -E '^Error|No space' "$tmp/dl" | head -n 1)"
    return 0
  fi
  ls "$tmp"/rpms/*.rpm >/dev/null 2>&1 || { printf 'download\tnone\n'; return 0; }
  awk -F'\t' '$1 == "remove" { print $2 }' "$tmp/parsed" > "$tmp/removed"
  LC_ALL=C rpm -U --test --nodeps --nosignature --nodigest --noplugins --oldpackage --replacepkgs "$tmp"/rpms/*.rpm \
    > "$tmp/test" 2>&1 || true
  printf 'download\tok\n'
  grep 'conflicts with file from package' "$tmp/test" | awk '{
      for (i = 2; i < NF; i++) if ($i == "of" && $(i - 1) == "install") new = $(i + 1)
      print $NF "\t" new }' | while IFS="$(printf '\t')" read -r old new; do
    name=$(echo "$old" | nevra_name)
    grep -qxF "$name" "$tmp/removed" || printf 'conflict\t%s\t%s\n' "$name" "$(echo "$new" | nevra_name)"
  done | sort -u
}

# --- packages -----------------------------------------------------------------------------------------------------
python39() { rpm -qa --qf '%{NAME}\n' 'python39*' 2>/dev/null | sort -u | tr '\n' ' ' | sed 's/ $//'; }

conflicts() {
  p=$(python39)
  if [ -n "$p" ]; then
    # shellcheck disable=SC2086
    if out=$(LC_ALL=C rpm -e --test $p 2>&1); then
      printf 'python39\t%s\tremovable\n' "$p"
    else
      printf 'python39\t%s\tneeded by %s\n' "$p" \
        "$(printf '%s\n' "$out" | sed -n 's/.*is needed by (installed) //p' | sort -u | tr '\n' ' ' | sed 's/ $//')"
    fi
  fi
  if rpm -q iptables-ebtables >/dev/null 2>&1; then printf 'ebtables\tiptables-ebtables\n'; fi
}

vendor() {
  rpm -qa --qf '%{NAME}\t%{VENDOR}\n' | while IFS="$(printf '\t')" read -r name ven; do
    case $ven in *Rocky*|*AlmaLinux*|*CloudLinux*|*Fedora*|*CentOS*|*'Red Hat'*) continue ;; esac
    rpm -q --requires "$name" 2>/dev/null | awk -v p="$name" '
      { l = $1; c = "" }
      l ~ /^libcrypt\.so\.1/ { c = "libxcrypt-compat" }
      l ~ /^lib(ssl|crypto)\.so\.1\.1/ { c = "compat-openssl11" }
      l ~ /^lib(ldap|lber|ldap_r)-2\.4\.so/ { c = "openldap-compat" }
      l ~ /^libnsl\.so\.1/ { c = "libnsl" }
      l ~ /^(libpython3\.6m\.so|libffi\.so\.6)/ { c = "-" }
      c != "" { sub(/\(.*/, "", l); print p "\t" l "\t" c }' | sort -u
  done
}

piptools() {
  for f in "$root"/usr/local/bin/*; do
    [ -f "$f" ] || continue
    line=$(head -n 1 "$f" 2>/dev/null | tr -d '\r') || continue
    case $line in '#!'*python*) printf '%s\t%s\n' "${f#"$root"}" "${line#\#!}" ;; esac
  done
}

sha1_key() {   # armored key on stdin: 0 when every user ID certification (or a subkey binding) is SHA-1
  GNUPGHOME=$1 gpg --batch --list-packets 2>/dev/null | awk '
    /^:signature packet:/ { insig = 1; next }
    insig && /sigclass/ { c = $NF; next }
    insig && /digest algo/ {
      a = $3; sub(/,/, "", a); insig = 0
      if (c ~ /^0x1[0-3]$/) { if (a == 2) s1++; else other++ }
      if (c == "0x18" && a == 2) bind++ }
    END { exit !((s1 > 0 && other == 0) || bind > 0) }'
}

keys() {   # FROM
  case $1 in 8) old=" 6d745a60 8483c65d 2f86d6a1 ced7258b " ;; *) old=" " ;; esac   # Rocky, CentOS, EPEL, Alma 8
  g=$(mktemp -d "${HM_EL_TMP:-/tmp}/hm-el-gpg.XXXXXX")
  trap 'rm -rf "$g"' EXIT INT TERM
  ids=" "
  for f in "$root"/etc/pki/rpm-gpg/*; do
    [ -f "$f" ] || continue
    ids="$ids$(GNUPGHOME=$g gpg --batch --with-colons --show-keys "$f" 2>/dev/null | awk -F: '$1 == "pub" || $1 == "sub" { printf "%s ", tolower(substr($5, 9)) }')"
  done
  rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE}\t%{VERSION}\t%{SUMMARY}\n' 2>/dev/null | grep '^gpg-pubkey' |
  while IFS="$(printf '\t')" read -r nvr ver summary; do
    flags=""
    case $old in *" $ver "*) flags="el$1" ;; esac
    if rpm -q --qf '%{DESCRIPTION}' "$nvr" 2>/dev/null | sha1_key "$g"; then flags="${flags:+$flags,}sha1"; fi
    case $ids in *" $ver "*) ;; *) flags="${flags:+$flags,}nofile" ;; esac
    printf '%s\t%s\t%s\n' "$nvr" "${flags:-ok}" "$summary"
  done
}

leftovers() { rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}.%{ARCH}\n' | awk -F'\t' -v t=".el$1" 'index($2, t) && $1 != "gpg-pubkey"' | sort; }

matching() {   # NAME PATTERN…: print NAME when a shell pattern matches it
  n=$1; shift
  for p in "$@"; do
    # shellcheck disable=SC2254
    case $n in
      $p) echo "$n"; return 0 ;;
    esac
  done
}

removable() {   # FROM PATTERN…: the installed FROM packages matching a pattern, minus what other packages still need
  from=$1; shift
  cand=$(leftovers "$from" | cut -f1 | while read -r n; do matching "$n" "$@"; done | sort -u | tr '\n' ' ')
  i=0
  while [ -n "${cand% }" ] && [ $i -lt 8 ]; do
    # shellcheck disable=SC2086
    out=$(LC_ALL=C rpm -e --test $cand 2>&1) && break
    needed=$(printf '%s\n' "$out" | sed -n 's/^[[:space:]]*\(.*\) is needed by (installed) .*/\1/p')
    [ -n "$needed" ] || { cand=""; break; }
    keep=""
    for n in $cand; do
      # a capability another package needs: drop the candidate that provides it
      if printf '%s\n' "$needed" | while read -r cap; do rpm -q --whatprovides "$cap" --qf '%{NAME}\n' 2>/dev/null; done |
         grep -qxF "$n"; then continue; fi
      keep="$keep$n "
    done
    [ "$keep" = "$cand" ] && { cand=""; break; }
    cand=$keep; i=$((i + 1))
  done
  for n in $cand; do echo "$n"; done
}

review() { find "$root"/etc \( -name '*.rpmnew' -o -name '*.rpmsave' \) -newer "$1" 2>/dev/null | sed "s#^$root##" | sort; }

# --- the upgrade --------------------------------------------------------------------------------------------------
prepare() {   # FROM TO VENDOR DISABLE
  from=$1 to=$2 ven=$3 dis=$4
  epel=no; has_epel && epel=yes
  crb=$epel
  repos "$from" | awk -F'\t' '$2 == "powertools"' | grep -q . && crb=yes
  mods=$(modules | cut -d: -f1 | sort -u | tr '\n' ' ')
  if [ -n "${mods% }" ]; then
    # shellcheck disable=SC2086
    dnf -y -q module reset $mods && printf 'done\tmodule reset\t%s\n' "${mods% }"
  fi
  p=$(python39)
  if [ -n "$p" ]; then
    # shellcheck disable=SC2086
    rpm -e $p && printf 'done\tremoved\t%s\n' "$p"
  fi
  if rpm -q iptables-ebtables >/dev/null 2>&1; then
    rpm -e --nodeps iptables-ebtables && printf 'done\tremoved\tiptables-ebtables (--nodeps)\n'
  fi
  if [ "$(rpm -q --qf '%{VERSION}' "$ven-release" 2>/dev/null | cut -d. -f1)" != "$to" ]; then
    tmp=$(mktemp -d "${HM_EL_TMP:-/var/tmp}/hm-el-release.XXXXXX")
    trap 'rm -rf "$tmp"' EXIT INT TERM
    targetrepos "$from" "$to" "$ven" "$dis" "$tmp/repos.d"
    pkgs="$ven-release $ven-repos $ven-gpg-keys"
    [ $epel = yes ] && pkgs="$pkgs epel-release"
    # shellcheck disable=SC2086
    LC_ALL=C dnf -q --releasever="$to" --setopt=reposdir="$tmp/repos.d" --setopt=cachedir="$tmp/cache" \
      --setopt=persistdir="$tmp/persist" --noplugins repoquery --latest-limit=1 --location $pkgs > "$tmp/urls"
    grep -q "/$ven-release-$to" "$tmp/urls" || { echo "no $ven-release $to found in the $to repositories" >&2; exit 1; }
    while read -r u; do
      case $u in http*://*) curl -fsSL -o "$tmp/${u##*/}" "$u" ;; esac
    done < "$tmp/urls"
    rpm -Uvh --replacepkgs "$tmp"/*.rpm
    printf 'done\tswapped\t%s\n' "$(cd "$tmp" && ls ./*.rpm | sed 's#^\./##' | tr '\n' ' ')"
  fi
  for f in "$repodir"/*.repo; do
    [ -f "$f" ] && [ "$(file_kind "$f")" = third ] || continue
    rewrite_file "$from" "$to" "$f" > "$f.hm-new"
    if [ -n "$dis" ]; then disable_sections "$dis" "$f.hm-new" > "$f.hm-new2"; mv "$f.hm-new2" "$f.hm-new"; fi
    if cmp -s "$f" "$f.hm-new"; then rm -f "$f.hm-new"; continue; fi
    [ -e "$f.hm-el$from" ] || cp -p "$f" "$f.hm-el$from"
    cat "$f.hm-new" > "$f" && rm -f "$f.hm-new"
    printf 'done\trewritten\t%s\n' "${f#"$root"}"
  done
  if [ $crb = yes ]; then
    for f in "$repodir"/*.repo; do
      [ -f "$f" ] && grep -q '^\[crb\]' "$f" || continue
      enable_section crb "$f" > "$f.hm-new"
      if cmp -s "$f" "$f.hm-new"; then rm -f "$f.hm-new"; continue; fi
      cat "$f.hm-new" > "$f" && rm -f "$f.hm-new"
      printf 'done\tenabled\tcrb (%s)\n' "${f#"$root"}"
    done
  fi
  dnf -q clean all >/dev/null 2>&1 || true
}

sync() {   # TO LOG [PKG…]
  to=$1 log=$2; shift 2
  exec > "$log" 2>&1   # truncated: a re-run after a failed transaction test starts a clean log
  echo "homelab-manager: distro-sync to EL$to started $(date '+%F %T')"
  dnf -y --releasever="$to" --allowerasing --setopt=deltarpm=false --exclude='iptables-legacy*' distro-sync
  if [ $# -gt 0 ]; then dnf -y --releasever="$to" --exclude='iptables-legacy*' install "$@"; fi
  echo "homelab-manager: distro-sync finished $(date '+%F %T')"
  # the EL8 rpm database (bdb) is read-only for EL9's rpm: convert it to sqlite; the playbook checks the result
  rpm --rebuilddb || echo "homelab-manager: rpm --rebuilddb failed"
}

leapp_run() {   # preupgrade|upgrade LOG
  exec > "$2" 2>&1
  echo "homelab-manager: leapp $1 started $(date '+%F %T')"
  leapp "$1"
  echo "homelab-manager: leapp $1 finished $(date '+%F %T')"
}

modules() {
  for f in "$root"/etc/dnf/modules.d/*.module; do
    [ -f "$f" ] || continue
    awk -F'=' '
      /^\[/ { if (n != "" && st == "enabled") print n ":" s; n = s = st = ""; next }
      { k = $1; gsub(/[ \t]/, "", k); v = $2; gsub(/^[ \t]+|[ \t]+$/, "", v) }
      k == "name" { n = v } k == "stream" { s = v } k == "state" { st = v }
      END { if (n != "" && st == "enabled") print n ":" s }' "$f"
  done | sort -u
}

case $mode in
  modules) modules ;;
  repos) [ $# -ge 1 ] || usage; repos "$1" ;;
  conflicts) conflicts ;;
  vendor) vendor ;;
  piptools) piptools ;;
  keys) [ $# -ge 1 ] || usage; keys "$1" ;;
  targetrepos) [ $# -ge 5 ] || usage; targetrepos "$@" ;;
  dryrun) [ $# -ge 4 ] || usage; dryrun "$@" ;;
  leftovers) [ $# -ge 1 ] || usage; leftovers "$1" ;;
  removable) [ $# -ge 2 ] || usage; removable "$@" ;;
  review) [ $# -ge 1 ] || usage; review "$1" ;;
  prepare) [ $# -ge 4 ] || usage; prepare "$@" ;;
  sync) [ $# -ge 2 ] || usage; sync "$@" ;;
  leapp) [ $# -ge 2 ] || usage; case $1 in preupgrade|upgrade) leapp_run "$@" ;; *) usage ;; esac ;;
  *) usage ;;
esac
