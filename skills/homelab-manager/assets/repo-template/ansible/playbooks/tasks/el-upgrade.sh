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
#   el-upgrade.sh keys FROM                        imported GPG keys: <nvr> TAB <flags> TAB <summary>; flags: elFROM
#                                                  (signed FROM), sha1, nofile (no /etc/pki/rpm-gpg file has it),
#                                                  unused (no installed package is signed with it), or ok
#   el-upgrade.sh dryrun FROM TO VENDOR DISABLE [TEST [RETIRED [CHOOSE]]]
#                                                  dnf --assumeno distro-sync against the TO repositories only, in a
#                                                  temporary root (a copy of the rpm database and the module state the
#                                                  upgrade will have; deleted afterwards): result/modular/remove/problem
#                                                  lines, foreign TAB <pkg> TAB <repo> TAB <kind> for a removal of a
#                                                  package installed from a repository that is not the distribution's,
#                                                  hidden TAB <pkg> TAB <key> for a SHA-1 signed package the transaction
#                                                  leaves as it is (TO's rpm skips its header), and a stream line per
#                                                  enabled module stream (see streams below). TEST=test also downloads
#                                                  the set and runs rpm --test for file conflicts, and reports space TAB
#                                                  <download MB> TAB <installed size change MB>. RETIRED: comma-separated
#                                                  TO streams past their end of support (nodejs:20); CHOOSE: streams the
#                                                  user picked (el_module_streams, nodejs:22)
#                                                  Also: downgrade TAB <pkg> TAB <from> TAB <to> TAB <repo>, relrepo
#                                                  lines (relrepos: the vendor's TO release package against its FROM
#                                                  repository files), and with TEST gpgfail lines (gpgcheck: a
#                                                  third-party package its repository's keys don't verify)
#   el-upgrade.sh leftovers FROM                   packages still built for FROM (.el8, module+el8, .EL.8): <name> TAB
#                                                  <version-release.arch> TAB <note>: hidden (SHA-1 signed header TO's rpm
#                                                  skips), needed by <pkg>… (other installed packages need it), or empty
#   el-upgrade.sh removed PACKAGES [PATTERN…]     packages of the backup's list (PACKAGES) gone now and not provided
#                                                  by another package, the known orphans (PATTERN) aside
#   el-upgrade.sh hidden                           installed packages rpm skips (SHA-1 signed headers on TO):
#                                                  <name> TAB <version-release.arch>
#   el-upgrade.sh removable FROM PATTERN…          installed FROM packages matching the patterns that rpm -e --test allows
#                                                  (+PATTERN: whatever the build)
#   el-upgrade.sh releasepkgs FROM                 FROM packages that own repository files (a vendor's release package,
#                                                  zabbix-release …el8) and that nothing needs: <name> TAB <files>, its
#                                                  repository files and keys (GitHub issue #266)
#   el-upgrade.sh repochanges BACKUP FROM TO       enabled third-party repositories whose URL changed in another way
#                                                  than prepare's rewrite of FROM to TO (BACKUP.tar.gz holds the
#                                                  repository files before): <id> TAB <before, rewritten> TAB <now>
#   el-upgrade.sh leappexclude [fix]               exclude <name>… of leapp's packages in dnf.conf's exclude=; fix
#                                                  takes them out
#   el-upgrade.sh selinux BACKUP [fix]             SELinux enforcing before (BACKUP.selinux) but not now: permissive
#                                                  <now> <config> <AVC denials since boot|?> <leapp's own, left out>,
#                                                  then denial <count> <comm> <scontext> <tcontext> <tclass> lines;
#                                                  fix, with none: enforcing again, restored <now> <config> <leapp's>
#   el-upgrade.sh dropset REMOVES PKG…             the SHA-1 signed packages PKG… accepted for removal, with what needs
#                                                  them when the upgrade removes that anyway (REMOVES, comma-separated):
#                                                  drop TAB <pkg> per package; blocked TAB <pkg> TAB <needed by> when a
#                                                  package the upgrade keeps needs one (rpm -e --test)
#   el-upgrade.sh settle lxc|vm [fix]              the known .rpmnew files: take <file> (why) or keep <file>: reason;
#                                                  fix puts the EL9 file in place: took <file> (…)
#   el-upgrade.sh review SINCE                     *.rpmnew / *.rpmsave in /etc, marked (before the upgrade) when
#                                                  older than SINCE (ctime), (no package owns it), (holds credentials)
#   el-upgrade.sh rdiff FILE…                      each FILE against its .rpmnew or .rpmsave, diff -u with the values
#                                                  of credential settings replaced by <redacted>
#
# Changing (the upgrade itself, after the snapshot):
#
#   el-upgrade.sh prepare FROM TO VENDOR DISABLE [REMOVE [ENABLE]]
#                                                  module streams reset and ENABLE (comma-separated name:stream, the
#                                                  ones the dry run kept or the user chose) enabled again, the known
#                                                  conflicting packages and REMOVE
#                                                  (comma-separated, accepted SHA-1 signed packages) removed, the
#                                                  release, repos and gpg-keys packages (and epel-release, RPM Fusion's
#                                                  release packages) swapped for TO, hard-coded third-party URLs
#                                                  rewritten, DISABLE switched off, CRB enabled, third-party
#                                                  release packages (releasepkgs) dropped from the rpm database
#                                                  only, so distro-sync can't upgrade them over files a role edits
#   el-upgrade.sh sync TO LOG [PKG…]               dnf distro-sync to TO (run in a transient systemd unit), then
#                                                  /run/hm-dist-upgrade.synced, rpm --rebuilddb and the compat packages
#                                                  PKG…; output to LOG (truncated), "homelab-manager: step …" and
#                                                  "homelab-manager: failed …" lines mark each step after distro-sync
#   el-upgrade.sh finish TO LOG [PKG…]             the steps after distro-sync again, appended to LOG (a synced host
#                                                  the run resumes: not restarted since)
#   el-upgrade.sh leapp preupgrade|upgrade LOG     leapp in the transient unit (VMs: ELevate), output to LOG
#   el-upgrade.sh leappfit FROM TO VENDOR EVR|-    leapp-data-VENDOR and the newest leapp-upgrade-elFROMtoelTO build
#                                                  whose repomap format is the data's (or EVR): installed|kept <evr>
#                                                  <format>, or nomatch <format> <evr>=<format|?>… (exit 3), nodata
#
# stream lines (GitHub issue #266): stream TAB <name> TAB <FROM stream> TAB <action> TAB <to> TAB <TO streams, comma,
# or -> TAB <proposal or -> TAB <package> TAB <its version> TAB <change>. action: keep (the same stream on TO, still
# supported: enabled again), chosen (CHOOSE names one TO has), badchoice (one TO doesn't have), retired (the same
# stream on TO is past its support), default (TO has no such stream, or CHOOSE says NAME:default: the reset leaves TO's default stream or the
# non-modular package; to is the version the dry run installs, change same|up|down|removed|-), reset (no package of
# it installed). package: the stream's package whose version is the stream (nodejs 20.19.2 for nodejs:20), or -.
# proposal: the oldest TO stream not older than FROM that is not retired.
#
# kind of a repository: os (the distribution's own), powertools (CRB on 9), epel, releasever (third-party, uses
# $releasever: works as is), hardcoded (third-party with el/8, rhel/8, RHEL_8, el8 … in its URL path, or a
# mirrorlist query value such as repo=free-el-updates-released-8: rewritten), plain (third-party without a release
# in its URL: kept). DISABLE: comma-separated repository ids switched off
# (enabled=0, marked #hm-disabled) for the dry run and the upgrade, e.g. a third-party repository with no EL9 build.
# A rewritten file keeps its original next to it as <file>.hm-el<FROM> (not read by dnf). VENDOR: rocky|almalinux.
# rpm's warnings go to /dev/null: on TO it warns about every SHA-1 signed header, and Ansible's script module would
# read them as output. HM_EL_ROOT (default /) lets tests run the file-based parts on a copy, with rpm, dnf and gpg
# stubbed in PATH. Nothing reads the caller's stdin: a command that would ask (dnf's "Importing GPG key … Is this ok
# [y/N]") gets end of file and fails instead of waiting forever under Ansible's script module (GitHub issue #266).
set -eu
exec </dev/null
root=${HM_EL_ROOT:-}
repodir=$root/etc/yum.repos.d
mode=${1:-}
[ $# -gt 0 ] && shift

usage() { echo "usage: $0 modules|repos|conflicts|vendor|piptools|keys|dryrun|leftovers|hidden|removed|removable|releasepkgs|repochanges|review|rdiff|settle|prepare|sync|finish|leapp|leappfit|leappexclude|selinux …" >&2; exit 2; }

# --- repository files ---------------------------------------------------------------------------------------------
owner() { rpm -qf --qf '%{NAME}\n' "$1" 2>/dev/null | head -n 1 || true; }

# the hard-coded release in a URL: path segments /el/8/, /el/updates/8/, /rhel/8/, /centos/8/, /rocky/8/, /almalinux/8/,
# /RHEL_8/, /el8/, /OL8/ …,
# or a query value ending in it: ?repo=free-el-updates-released-8&…, ?release=8 (RPM Fusion's mirrorlist, GitHub #266)
hard_re() {
  echo "/(el|EL|rhel|RHEL|centos|CentOS|redhat|RedHat|rocky|Rocky|almalinux|AlmaLinux|alma)/([a-z]+/)?$1(/|\$)|/(el|EL|rhel|RHEL)_$1(/|\$)|/(el|rhel|centos|OL|ol)$1(/|\$)|[?&][A-Za-z_]+=([^&#]*[-_]|[^&#]*(el|EL))?$1(&|\$)"
}

rewrite_file() {   # FROM TO FILE: hard-coded releases on URL lines move to TO (a query value only on mirrorlist/metalink)
  sed -E \
    -e "/^[[:space:]]*(baseurl|mirrorlist|metalink|gpgkey)[[:space:]]*=|^[[:space:]]+[a-z]+:\\//{
          s#/(el|EL|rhel|RHEL|centos|CentOS|redhat|RedHat|rocky|Rocky|almalinux|AlmaLinux|alma)/([a-z]+/)?$1(/|\$)#/\\1/\\2$2\\3#g
          s#/(el|EL|rhel|RHEL)_$1(/|\$)#/\\1_$2\\2#g
          s#/(el|rhel|centos|OL|ol)$1(/|\$)#/\\1$2\\2#g
        }" \
    -e "/^[[:space:]]*(mirrorlist|metalink)[[:space:]]*=/s#([?&][A-Za-z_]+=([^&#]*[-_]|[^&#]*(el|EL))?)$1(&|\$)#\\1$2\\4#g" "$3"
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

repo_file() {   # ID → the repository file that defines it, enabled or not
  for f in "$repodir"/*.repo; do
    [ -f "$f" ] || continue
    if awk -v id="$1" '/^[ \t]*\[[^]]+\][ \t]*$/ { s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); if (s == id) { hit = 1; exit } }
                       END { exit !hit }' "$f"; then echo "$f"; return 0; fi
  done
  return 1
}

origin_kind() {   # REPO (dnf's from_repo of an installed package) → os | epel | third | local | gone
  case $1 in anaconda|System|@System|'<unknown>'|'') echo os; return 0 ;; commandline|@commandline) echo local; return 0 ;; esac
  if f=$(repo_file "$1"); then file_kind "$f"; return 0; fi
  # a distribution repository renamed since (CentOS BaseOS → baseos, a migration to Rocky or Alma)
  case $(echo "$1" | tr 'A-Z' 'a-z') in
    baseos|appstream|powertools|crb|extras|plus|devel|ha|resilientstorage|rt|nfv|centosplus|fasttrack|cr|base|updates) echo os ;;
    *) echo gone ;;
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

# RPM Fusion's repository files hard-code the release (…-released-8, RPM-GPG-KEY-rpmfusion-free-el-8): prepare swaps
# these release packages for the TO ones, which bring the TO files and keys (GitHub issue #266)
third_release() { rpm -qa --qf '%{NAME}\n' 'rpmfusion-*-release*' 2>/dev/null | sort -u; }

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
    /^[ \t]+replacing[ \t]/ { n = $2; sub(/\.[^.]*$/, "", n); print "change\t" n; next }
    sec ~ /^Removing/ && /^ [^ ]/ { print "remove\t" $1 }
    sec ~ /^(Upgrading|Downgrading|Reinstalling)/ && /^ [^ ]/ { print "change\t" $1 }
    # the version a package gets: name arch [epoch:]version-release repo size, a long name on a line of its own
    # and the repository it comes from (repo TAB name TAB id; down TAB name for a downgrade, GitHub issue #266)
    sec ~ /^(Upgrading|Downgrading|Reinstalling|Installing)/ && sec !~ /module/ && /^ [^ ]/ {
      if (sec ~ /^Downgrading/) print "down\t" $1
      if (NF >= 3) { v = $3; sub(/^[0-9]+:/, "", v); sub(/-[^-]*$/, "", v); print "ver\t" $1 "\t" v; pend = ""
                     if (NF >= 4) print "repo\t" $1 "\t" $4 }
      else pend = $1
      next }
    pend != "" && /^   +[^ ]/ && NF >= 2 { v = $2; sub(/^[0-9]+:/, "", v); sub(/-[^-]*$/, "", v); print "ver\t" pend "\t" v
                                            if (NF >= 3) print "repo\t" pend "\t" $3; pend = ""; next }
    { pend = "" }
    END { print "modular\t" modular + 0; print "result\t" ((ok && !err) ? "ok" : "failed") }'
}

nevra_name() { awk '{ n = $0; sub(/\.[^.]*$/, "", n); sub(/-[^-]*$/, "", n); sub(/-[^-]*$/, "", n); print n }'; }

sha1_pkgs() {   # installed packages whose header is signed with SHA-1: <name> TAB <key id>
  rpm -qa --qf '%{NAME}\t%|RSAHEADER?{%{RSAHEADER:pgpsig}}:{%|DSAHEADER?{%{DSAHEADER:pgpsig}}:{(none)}|}|\n' 2>/dev/null |
    awk -F'\t' '$1 != "gpg-pubkey" && $2 ~ /\/SHA1,/ { k = $2; sub(/.*Key ID /, "", k); print $1 "\t" substr(k, length(k) - 7) }' |
    sort -u
}

module_file() {   # DIR NAME STREAM: the state `dnf module enable NAME:STREAM` leaves
  printf '[%s]\nname=%s\nstream=%s\nprofiles=\nstate=enabled\n' "$2" "$2" "$3" > "$1/$2.module"
}

# the module streams of the upgrade (GitHub issue #266): RETIRED CHOOSE ENABLED MODULE_LIST PACKAGES → stream lines,
# change still - (stream_change fills it in after the dry run)
stream_plan() {
  awk -F'\t' -v retired=",$1," -v choose=",$2," '
    function vcmp(a, b,   x, y, n, m, i) {
      n = split(a, x, "."); m = split(b, y, ".")
      for (i = 1; i <= (n > m ? n : m); i++) { if (x[i] + 0 < y[i] + 0) return -1; if (x[i] + 0 > y[i] + 0) return 1 }
      return 0 }
    function numeric(s) { return s ~ /^[0-9]+(\.[0-9]+)*$/ }
    FILENAME == ARGV[1] { split($0, e, ":"); en[++ne] = e[1]; from[ne] = e[2]; want[e[1]] = 1; next }
    FILENAME == ARGV[2] {   # dnf module list: name stream [flags] profiles summary
      split($0, w, /[ \t]+/)
      if (!(w[1] in want) || w[2] == "") next
      if (!((w[1] SUBSEP w[2]) in seen)) { seen[w[1], w[2]] = 1; st[w[1]] = st[w[1]] " " w[2] }
      next }
    {   # name version modularitylabel (name:stream:version:context)
      if ($3 == "" || $3 == "(none)") next
      split($3, l, ":"); k = l[1] ":" l[2]; cnt[k]++
      if ($2 == l[2] || index($2, l[2] ".") == 1) {   # the package whose version is the stream
        if ($1 == l[1] || !(k in pkg) || (pkg[k] != l[1] && $1 < pkg[k])) { pkg[k] = $1; pv[k] = $2 }
      } }
    END {
      for (i = 1; i <= ne; i++) {
        n = en[i]; f = from[i]; k = n ":" f
        m = split(st[n], s, " ")
        for (a = 1; a <= m; a++) for (b = a + 1; b <= m; b++)   # in version order
          if ((numeric(s[a]) && numeric(s[b]) && vcmp(s[a], s[b]) > 0) || (!(numeric(s[a]) && numeric(s[b])) && s[a] > s[b])) { t = s[a]; s[a] = s[b]; s[b] = t }
        avail = ""; has = 0; prop = "-"
        for (a = 1; a <= m; a++) {
          avail = avail (a > 1 ? "," : "") s[a]
          if (s[a] == f) has = 1
          if (prop == "-" && numeric(f) && numeric(s[a]) && vcmp(s[a], f) >= 0 && index(retired, "," n ":" s[a] ",") == 0) prop = s[a]
        }
        if (avail == "") avail = "-"
        c = ""
        if (match(choose, "," n ":[^,]+")) { c = substr(choose, RSTART + length(n) + 2, RLENGTH - length(n) - 2) }
        if (c == "default") { act = "default"; to = "-" }   # NAME:default: the plain packages of TO (GitHub issue #286)
        else if (c != "") { act = index("," avail ",", "," c ",") ? "chosen" : "badchoice"; to = c }
        else if (!(k in cnt)) { act = "reset"; to = "-" }
        else if (has && index(retired, "," k ",")) { act = "retired"; to = "-" }
        else if (has) { act = "keep"; to = f }
        else { act = "default"; to = "-" }
        printf "stream\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t-\n", n, f, act, to, avail, prop, (k in pkg) ? pkg[k] : "-", (k in pkg) ? pv[k] : "-"
      } }' "$3" "$4" "$5"
}

# PLAN PARSED REMOVED: the plan's stream lines, a default one with what the dry run installs instead
stream_change() {
  awk -F'\t' -v OFS='\t' '
    function vcmp(a, b,   x, y, n, m, i) {
      n = split(a, x, "."); m = split(b, y, ".")
      for (i = 1; i <= (n > m ? n : m); i++) { if (x[i] + 0 < y[i] + 0) return -1; if (x[i] + 0 > y[i] + 0) return 1 }
      return 0 }
    FILENAME == ARGV[1] { line[++nl] = $0; next }
    FILENAME == ARGV[2] { if ($1 == "ver") ver[$2] = $3; next }
    { gone[$1] = 1 }
    END {
      for (i = 1; i <= nl; i++) {
        split(line[i], p, "\t")
        if (p[4] == "default" && p[8] != "-") {
          if (p[8] in gone) { p[5] = "-"; p[10] = "removed" }
          else if (p[8] in ver) {
            p[5] = ver[p[8]]; k = split(p[3], f, "."); split(p[5], v, "."); t = v[1]
            for (j = 2; j <= k; j++) t = t "." v[j]
            p[10] = (t == p[3]) ? "same" : (vcmp(t, p[3]) < 0 ? "down" : "up")
          }
        }
        print p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10]
      } }' "$1" "$2" "${3:-/dev/null}"
}

section_ids() {   # FILE…: every section id, enabled or not
  awk '/^[ \t]*\[[^]]+\][ \t]*$/ { s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); print s }' "$@" 2>/dev/null | sort -u
}

# The vendor's TO release package against its FROM repository files (GitHub issue #266: zabbix-release el9 has no
# zabbix-non-supported any more, and fping came from it): relrepo TAB <pkg> TAB <section> TAB gone TAB <installed
# from it, comma, or -> for an enabled FROM section the TO package doesn't have; relrepo TAB <pkg> TAB <section> TAB
# new TAB - for one only TO has; relrepo TAB <pkg> TAB - TAB none TAB - when the TO repositories have no TO build
relrepos() {   # FROM TO TMP DNFOPTS…
  from=$1 to=$2 rt=$3/rel; shift 3
  releasepkgs "$from" > "$rt.list" 2>/dev/null || true
  [ -s "$rt.list" ] || return 0
  mkdir -p "$rt"
  while IFS="$(printf '\t')" read -r p files; do
    url=$(LC_ALL=C dnf -q "$@" repoquery --latest-limit=1 --location "$p" 2>/dev/null | grep -E '^https?://' | head -n 1 || true)
    if [ -z "$url" ]; then printf 'relrepo\t%s\t-\tnone\t-\n' "$p"; continue; fi
    rm -rf "$rt/x" && mkdir -p "$rt/x"
    curl -fsSL -o "$rt/p.rpm" "$url" 2>/dev/null &&
      (cd "$rt/x" && rpm2cpio "$rt/p.rpm" | cpio -idm --quiet '*.repo' 2>/dev/null) || true
    new=$(find "$rt/x" -name '*.repo' -type f 2>/dev/null)
    [ -n "$new" ] || { printf 'relrepo\t%s\t-\tnone\t-\n' "$p"; continue; }
    # shellcheck disable=SC2086
    section_ids $new > "$rt/to"
    : > "$rt/from"
    for f in $files; do
      case $f in *.repo) [ -f "$root$f" ] && sections "$root$f" | cut -f1 >> "$rt/from" ;; esac
    done
    sort -u -o "$rt/from" "$rt/from"
    # shellcheck disable=SC2086
    all=$(for f in $files; do case $f in (*.repo) [ -f "$root$f" ] && section_ids "$root$f" ;; esac; done | sort -u)
    grep -vxF -f "$rt/to" "$rt/from" | while read -r s; do
      [ -s "$rt/installed" ] || LC_ALL=C dnf -q --disablerepo='*' repoquery --installed --qf '%{name} %{from_repo}' \
        2>/dev/null | sort -u > "$rt/installed" || true
      inst=$(awk -v s="$s" '$2 == s { print $1 }' "$rt/installed" | paste -sd ',' -)
      printf 'relrepo\t%s\t%s\tgone\t%s\n' "$p" "$s" "${inst:--}"
    done
    printf '%s\n' "$all" | grep -vxF -f - "$rt/to" | while read -r s; do printf 'relrepo\t%s\t%s\tnew\t-\n' "$p" "$s"; done
  done < "$rt.list"
}

# GPG keys a repository lists: gpgcheck TAB 0|1, then key TAB <url> per key ($releasever, $basearch filled in)
repo_keys() {   # DIR ID TO
  for f in "$1"/*.repo; do
    [ -f "$f" ] || continue
    awk -v id="$2" -v rel="$3" -v arch="$(uname -m)" '
      function out(v,   a, n, i) { gsub(/\$releasever/, rel, v); gsub(/\$basearch/, arch, v)
                                    n = split(v, a, /[ \t,]+/); for (i = 1; i <= n; i++) if (a[i] != "") print "key\t" a[i] }
      /^[ \t]*[#;]/ { next }
      /^[ \t]*\[[^]]+\][ \t]*$/ { s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); in_s = (s == id); k = ""; next }
      !in_s { next }
      /^[ \t]*[A-Za-z_]+[ \t]*=/ {
        k = $0; sub(/[ \t]*=.*/, "", k); gsub(/[ \t]/, "", k); v = $0; sub(/^[^=]*=[ \t]*/, "", v)
        if (k == "gpgcheck") print "gpgcheck\t" ((v ~ /^(1|yes|true|True|on)/) ? 1 : 0)
        if (k == "gpgkey") out(v)
        next }
      k == "gpgkey" && /^[ \t]+[^ \t]/ { out($0) }' "$f"
  done
}

# the downloaded packages of third-party repositories that check signatures, each against the keys its repository
# lists, in a scratch rpm database (the dry run runs --nogpgcheck: its root has no keys; GitHub issue #266):
# gpgfail TAB <pkg> TAB <repo> TAB <the package's key id or unsigned> TAB <listed key ids, comma, or none>
gpgcheck() {   # TMP TO
  tmp=$1
  for r in "$tmp"/rpms/*.rpm; do
    [ -f "$r" ] || continue
    n=$(rpm -qp --nosignature --nodigest --qf '%{NAME}' "$r" 2>/dev/null) || continue
    repo=$(awk -F'\t' -v n="$n" '$1 == "repo" && $2 == n { print $3; exit }' "$tmp/parsed")
    # the distribution's and EPEL's (hm-*): dnf checks them with their own keys; the rest are third-party
    case $repo in ''|hm-*) continue ;; esac
    kd=$tmp/keys/$repo
    if [ ! -d "$kd" ]; then
      mkdir -p "$kd"
      repo_keys "$tmp/repos.d" "$repo" "$2" > "$kd.list"
      rpm --dbpath "$kd" --initdb 2>/dev/null || true
      i=0
      awk -F'\t' '$1 == "key" { print $2 }' "$kd.list" | while read -r u; do
        i=$((i + 1))
        case $u in
          file://*) cp "$root${u#file://}" "$kd.k$i" 2>/dev/null || continue ;;
          http*://*) curl -fsSL -o "$kd.k$i" "$u" 2>/dev/null || continue ;;
          *) continue ;;
        esac
        rpm --dbpath "$kd" --import "$kd.k$i" 2>/dev/null || true
      done
    fi
    grep -q "^gpgcheck	0$" "$kd.list" && continue
    LC_ALL=C rpm --dbpath "$kd" -K "$r" 2>/dev/null | grep -q 'signatures OK' && continue
    id=$(rpm -qp --nosignature --nodigest --qf '%|RSAHEADER?{%{RSAHEADER:pgpsig}}:{%|DSAHEADER?{%{DSAHEADER:pgpsig}}:{(none)}|}|' "$r" 2>/dev/null |
         sed -n 's/.*Key ID \([0-9a-fA-F]*\).*/\1/p' | awk '{ print tolower(substr($1, length($1) - 7)) }')
    listed=$(rpm --dbpath "$kd" -q gpg-pubkey --qf '%{VERSION}\n' 2>/dev/null | grep -v 'not installed' | paste -sd ',' - || true)
    printf 'gpgfail\t%s\t%s\t%s\t%s\n' "$n" "$repo" "${id:-unsigned}" "${listed:-none}"
  done
}

dryrun() {   # FROM TO VENDOR DISABLE [TEST [RETIRED [CHOOSE]]]
  tmp=$(mktemp -d "${HM_EL_TMP:-/var/tmp}/hm-el-dryrun.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT INT TERM
  targetrepos "$1" "$2" "$3" "$4" "$tmp/repos.d"
  test=${5:-} retired=${6:-} choose=${7:-} from=$1 to=$2
  # a root of its own: EL8's dnf has no modulesdir option, so the module state the upgrade will have (the streams
  # reset, the kept or chosen ones enabled) lives in a copy; the host's rpm database and module state stay as they are
  r=$tmp/root
  mkdir -p "$r/etc/dnf/modules.d" "$r/var/lib/rpm"
  for f in "$root"/var/lib/rpm/*; do
    case ${f##*/} in __db.*) ;; *) [ -f "$f" ] && cp -p "$f" "$r/var/lib/rpm/" ;; esac
  done
  set -- --installroot="$r" --releasever="$2" --setopt=reposdir="$tmp/repos.d" --setopt=cachedir="$tmp/cache" \
         --setopt=persistdir="$tmp/persist" --setopt=logdir="$tmp" --setopt=module_platform_id="platform:el$2" \
         --exclude='iptables-legacy*' --nogpgcheck --noplugins --allowerasing
  modules > "$tmp/enabled"
  if [ -s "$tmp/enabled" ]; then
    # shellcheck disable=SC2046
    LC_ALL=C dnf "$@" module list $(cut -d: -f1 "$tmp/enabled" | sort -u) > "$tmp/mlist" 2>/dev/null || true
    rpm -qa --nosignature --nodigest --qf '%{NAME}\t%{VERSION}\t%{MODULARITYLABEL}\n' 2>/dev/null > "$tmp/mpkgs"
    stream_plan "$retired" "$choose" "$tmp/enabled" "$tmp/mlist" "$tmp/mpkgs" > "$tmp/plan"
    awk -F'\t' '$4 == "keep" || $4 == "chosen" { print $2 "\t" $5 }' "$tmp/plan" |
      while IFS="$(printf '\t')" read -r n s; do module_file "$r/etc/dnf/modules.d" "$n" "$s"; done
  fi
  LC_ALL=C dnf "$@" --assumeno distro-sync > "$tmp/out" 2>&1 || true
  parse_dnf < "$tmp/out" > "$tmp/parsed"
  grep -Ev '^(change|ver|repo|down)	' "$tmp/parsed" || true
  # a downgrade of a plain package (fping 5.2 el8 → 5.1 el9 from a third-party repository; GitHub issue #266)
  awk -F'\t' '$1 == "down" { print $2 }' "$tmp/parsed" | sort -u | while read -r n; do
    printf 'downgrade\t%s\t%s\t%s\t%s\n' "$n" "$(rpm -q --nosignature --nodigest --qf '%{VERSION}\n' "$n" 2>/dev/null | head -n 1)" \
      "$(awk -F'\t' -v n="$n" '$1 == "ver" && $2 == n { print $3; exit }' "$tmp/parsed")" \
      "$(awk -F'\t' -v n="$n" '$1 == "repo" && $2 == n { print $3; exit }' "$tmp/parsed")"
  done
  relrepos "$from" "$to" "$tmp" "$@"
  awk -F'\t' '$1 == "remove" { print $2 }' "$tmp/parsed" | sort -u > "$tmp/removed"
  [ ! -s "$tmp/enabled" ] || stream_change "$tmp/plan" "$tmp/parsed" "$tmp/removed"
  { awk -F'\t' '$1 == "remove" || $1 == "change" { print $2 }' "$tmp/parsed"; third_release; } | sort -u > "$tmp/changed"
  # a removal of a package from another repository: one with no TO build here (or disabled)
  if [ -s "$tmp/removed" ]; then
    # shellcheck disable=SC2046
    LC_ALL=C dnf -q --disablerepo='*' repoquery --installed --qf '%{name} %{from_repo}' $(cat "$tmp/removed") 2>/dev/null |
      sort -u | while read -r n r; do
        k=$(origin_kind "$r")
        [ "$k" = os ] || printf 'foreign\t%s\t%s\t%s\n' "$n" "$r" "$k"
      done
  fi
  # a SHA-1 signed package the transaction neither upgrades nor removes: TO's rpm skips its header
  sha1_pkgs | while IFS="$(printf '\t')" read -r n k; do
    grep -qxF "$n" "$tmp/changed" || printf 'hidden\t%s\t%s\n' "$n" "$k"
  done
  grep -q '^result	ok' "$tmp/parsed" && [ "$test" = test ] || return 0
  # file conflicts show only at the transaction test: download the set, then rpm --test (nothing installed)
  if ! LC_ALL=C dnf "$@" -y --downloadonly --downloaddir="$tmp/rpms" distro-sync > "$tmp/dl" 2>&1; then
    printf 'download\tfailed\t%s\n' "$(grep -E '^Error|No space' "$tmp/dl" | head -n 1)"
    return 0
  fi
  ls "$tmp"/rpms/*.rpm >/dev/null 2>&1 || { printf 'download\tnone\n'; return 0; }
  LC_ALL=C rpm -U --test --nodeps --nosignature --nodigest --noplugins --oldpackage --replacepkgs "$tmp"/rpms/*.rpm \
    > "$tmp/test" 2>&1 || true
  printf 'download\tok\n'
  gpgcheck "$tmp" "$to"
  # the space the run needs: the downloaded set (dnf's cache in /var) and what the installed packages grow by
  # (the new set minus the packages it replaces or removes; obsoleted ones under another name are not subtracted)
  rpm -qp --nosignature --nodigest --qf '%{NAME}\t%{SIZE}\n' "$tmp"/rpms/*.rpm 2>/dev/null > "$tmp/newsize" || true
  rpm -qa --nosignature --nodigest --qf '%{NAME}\t%{SIZE}\n' 2>/dev/null > "$tmp/oldsize" || true
  printf 'space\t%s\t%s\n' "$(du -sk "$tmp/rpms" | awk '{ printf "%d", ($1 + 1023) / 1024 }')" \
    "$(awk -F'\t' 'FILENAME == ARGV[1] { gone[$1] = 1; next }
                    FILENAME == ARGV[2] { new[$1] += $2; add += $2; next }
                    ($1 in new) || ($1 in gone) { old += $2 }
                    END { d = (add - old) / 1048576; printf "%d", (d < 0 ? d - 0.5 : d + 0.5) }' \
         "$tmp/removed" "$tmp/newsize" "$tmp/oldsize")"
  # a package against its own name-version-release.arch is a reinstall, not a conflict: a vendor without a dist
  # tag builds it again for TO (mongodb-database-tools-100.20.1-1.x86_64), dnf replaces the installed copy, while
  # rpm -U --replacepkgs here checks the files of both (GitHub issue #266)
  grep 'conflicts with file from package' "$tmp/test" | awk '{
      for (i = 2; i < NF; i++) if ($i == "of" && $(i - 1) == "install") new = $(i + 1)
      if ($NF != new) print $NF "\t" new }' | while IFS="$(printf '\t')" read -r old new; do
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
  rpm -qa --qf '%{NAME}\t%{VENDOR}\n' 2>/dev/null | while IFS="$(printf '\t')" read -r name ven; do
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
    line=$(head -n 1 "$f" 2>/dev/null | tr -d '\r\000') || continue   # a binary: bash warns about NUL bytes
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
  # the keys installed packages are signed with (the last 8 hex digits of the key id, as gpg-pubkey's version)
  signers=" $(rpm -qa --qf '%{RSAHEADER:pgpsig}\n%{DSAHEADER:pgpsig}\n%{SIGPGP:pgpsig}\n%{SIGGPG:pgpsig}\n' 2>/dev/null |
             sed -n 's/.*Key ID \([0-9a-fA-F]\{8,\}\).*/\1/p' | awk '{ print tolower(substr($1, length($1) - 7)) }' |
             sort -u | tr '\n' ' ') "
  rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE}\t%{VERSION}\t%{SUMMARY}\n' 2>/dev/null | grep '^gpg-pubkey' |
  while IFS="$(printf '\t')" read -r nvr ver summary; do
    flags=""
    case $old in
      *" $ver "*) flags="el$1" ;;
      # a key that names the release: gpg(RPM Fusion free repository for EL (8) …), EL8, RHEL 8
      *) if printf '%s\n' "$summary" | grep -Eq "(^|[^A-Za-z])(EL|RHEL|EPEL)[ -]?(\\($1\\)|$1([^0-9.]|\$))"; then flags="el$1"; fi ;;
    esac
    if rpm -q --qf '%{DESCRIPTION}' "$nvr" 2>/dev/null | sha1_key "$g"; then flags="${flags:+$flags,}sha1"; fi
    case $ids in *" $ver "*) ;; *) flags="${flags:+$flags,}nofile" ;; esac
    case $signers in *" $ver "*) ;; *) flags="${flags:+$flags,}unused" ;; esac
    printf '%s\t%s\t%s\n' "$nvr" "${flags:-ok}" "$summary"
  done
}

visible() { printf ' %s ' "$(rpm -qa --qf '%{NAME} ' 2>/dev/null)"; }   # the names rpm lists (not the skipped headers)

# every package built for FROM: .el8, .el8_10, module+el8.10.0+…; --nosignature: also the ones TO's rpm skips
# a FROM build: .el8, module+el8, el8_10, and vendors' own spelling .EL.8 (rudder-agent 8.3.13-1.EL.8, GitHub #266)
built_for() {
  rpm -qa --nosignature --nodigest --qf '%{NAME}\t%{VERSION}-%{RELEASE}.%{ARCH}\n' 2>/dev/null |
    awk -F'\t' -v re="[.+]el[.]?$1([._+]|\$)" '$1 != "gpg-pubkey" && tolower($2) ~ re' | sort -u
}

leftovers() {   # FROM
  all=$(built_for "$1")
  [ -n "$all" ] || return 0
  vis=$(visible)
  names=" $(printf '%s\n' "$all" | cut -f1 | tr '\n' ' ') "
  printf '%s\n' "$all" | while IFS="$(printf '\t')" read -r n v; do
    case $vis in
      *" $n "*)   # what else needs it, leftovers aside: not removable alone
        need=$(LC_ALL=C rpm -e --test "$n" 2>&1 | sed -n 's/.* is needed by (installed) //p' | nevra_name | sort -u |
               while read -r d; do case $names in (*" $d "*) ;; (*) printf '%s ' "$d" ;; esac; done)
        note=${need:+needed by ${need% }} ;;
      *) note=hidden ;;
    esac
    printf '%s\t%s\t%s\n' "$n" "$v" "$note"
  done
}

# the packages of the backup's list (name-version-release.arch per line) that are gone, unless another package
# provides the name now (obsoleted or renamed) or a PATTERN (the known orphans the clean-up removes) matches it
removed() {   # PACKAGES PATTERN…
  list=$1; shift
  [ -f "$list" ] || return 0
  now=" $(rpm -qa --nosignature --nodigest --qf '%{NAME} ' 2>/dev/null) "
  nevra_name < "$list" | sort -u | while read -r n; do
    case $n in gpg-pubkey|'') continue ;; esac
    case $now in *" $n "*) continue ;; esac
    [ $# -gt 0 ] && [ -n "$(matching "$n" "$@")" ] && continue
    rpm -q --whatprovides "$n" >/dev/null 2>&1 && continue
    echo "$n"
  done
}

hidden() {
  vis=$(visible)
  rpm -qa --nosignature --nodigest --qf '%{NAME}\t%{VERSION}-%{RELEASE}.%{ARCH}\n' 2>/dev/null | sort -u |
    while IFS="$(printf '\t')" read -r n v; do
      case $vis in *" $n "*) ;; *) [ "$n" = gpg-pubkey ] || printf '%s\t%s\n' "$n" "$v" ;; esac
    done
}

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
  # +PATTERN: whatever the build (leapp's own packages, some built for EL9: leapp-deps-el9; GitHub issue #266)
  set -f; el="" any=""
  for p in "$@"; do case $p in +*) any="$any ${p#+}" ;; *) el="$el $p" ;; esac; done
  vis=$(visible)   # a hidden package can't be erased by name: leftovers reports it
  # shellcheck disable=SC2086
  cand=$( { if [ -n "$el" ]; then built_for "$from" | cut -f1 | while read -r n; do
                case $vis in (*" $n "*) matching "$n" $el ;; esac
              done; fi
            if [ -n "$any" ]; then for n in $vis; do matching "$n" $any; done; fi; } | sort -u | tr '\n' ' ')
  set +f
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

dropset() {   # REMOVES PKG…
  rmv=",$1,"; shift
  set=" $* " i=0
  while [ $i -lt 8 ]; do
    # shellcheck disable=SC2086
    out=$(LC_ALL=C rpm -e --test $set 2>&1) && break
    deps=$(printf '%s\n' "$out" | sed -n 's/.* is needed by (installed) //p' | nevra_name | sort -u)
    [ -n "$deps" ] || { printf 'blocked\t%s\t%s\n' "$(echo $set)" "$(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"; return 0; }
    added=no
    for d in $deps; do
      case $set in *" $d "*) continue ;; esac
      case $rmv in
        *",$d,"*) set="$set$d " added=yes ;;
        *) printf 'blocked\t%s\t%s\n' "$(echo $set)" "$d"; return 0 ;;
      esac
    done
    [ $added = yes ] || { printf 'blocked\t%s\t%s\n' "$(echo $set)" "$(echo $deps)"; return 0; }
    i=$((i + 1))
  done
  for p in $set; do printf 'drop\t%s\n' "$p"; done
}

# The known .rpmnew files an EL upgrade leaves, settled when the difference is understood (GitHub issue #266);
# rpm writes one only when the EL8 file had local edits, here usually the LXC image's. take: the EL9 file goes in
# place, the old one becomes .rpmsave; keep: the reason it stays for review.
#   vimrc            the EL9 file, with the old one's "set background=…" (the image's) carried over
#   sysconfig/sshd   when it sets nothing but what EL9's sshd ignores (SSH_USE_STRONG_RNG=0, CRYPTO_POLICY=)
#   pam.d/login, pam.d/systemd-user (LXC only)   when its other lines are all in the EL9 file (pam_console is gone
#                    on EL9): the EL9 file with pam_loginuid commented out as the image had it (unprivileged
#                    containers can't set the login uid)
#   yum.repos.d/pgdg-redhat-all.repo   (PostgreSQL's pgdg-redhat-repo, no el8 tag, so not dropped by prepare): the EL9
#                    file with exactly the sections enabled before, each one's exclude=/includepkgs= carried over;
#                    then dnf makecache for pgdg imports its key from the package's own key file (repo_gpgcheck=1
#                    would ask otherwise); an enabled section EL9 has no more is named (GitHub issue #266)
active() { grep -Ev '^[[:space:]]*(#|$)' "$1" | awk '{ $1 = $1; print }' | sort -u; }

# OLD NEW: NEW with OLD's enabled sections enabled (others off) and OLD's exclude=/includepkgs= per section;
# "#hm-gone <ids>" first when OLD enables sections NEW lacks
repo_merge() {
  awk '
    function sec(l,   s) { s = l; gsub(/^[ \t]*\[|\][ \t]*$/, "", s); return s }
    function kv(l,   k) { k = l; sub(/[ \t]*=.*/, "", k); gsub(/[ \t]/, "", k); return tolower(k) }
    FILENAME == ARGV[1] {
      if ($0 ~ /^[ \t]*\[[^]]+\][ \t]*$/) { s = sec($0); order[++n] = s; on[s] = 1; next }
      if (s == "" || $0 ~ /^[ \t]*[#;]/) next
      k = kv($0)
      if (k == "enabled") { v = $0; sub(/^[^=]*=[ \t]*/, "", v); on[s] = (v ~ /^(1|yes|true|True|on)/) }
      if (k == "exclude" || k == "excludepkgs" || k == "includepkgs") carry[s] = carry[s] $0 "\n"
      next }
    FNR == 1 { s = "" }
    /^[ \t]*\[[^]]+\][ \t]*$/ { flush(); s = sec($0); have[s] = 1; seen_en = 0; out = out $0 "\n"; next }
    /^[ \t]*$/ { blank = blank $0 "\n"; next }   # trailing blank lines of a section stay after what flush() adds
    { out = out blank; blank = "" }
    s != "" && $0 !~ /^[ \t]*[#;]/ && kv($0) == "enabled" { out = out "enabled=" ((s in on && on[s]) ? 1 : 0) "\n"; seen_en = 1; next }
    s != "" && (s in carry) && $0 !~ /^[ \t]*[#;]/ && (kv($0) == "exclude" || kv($0) == "excludepkgs" || kv($0) == "includepkgs") { next }
    { out = out $0 "\n" }
    function flush() {
      if (s != "") {
        if (!seen_en) out = out "enabled=" ((s in on && on[s]) ? 1 : 0) "\n"
        if (s in carry) out = out carry[s]
      }
      out = out blank; blank = ""
    }
    END {
      flush()
      for (i = 1; i <= n; i++) if (on[order[i]] && !(order[i] in have)) gone = gone (gone == "" ? "" : ",") order[i]
      if (gone != "") print "#hm-gone " gone
      printf "%s", out }' "$1" "$2"
}

settle() {
  lxc=$1 fix=${2:-} t=$(mktemp)
  pg=/etc/yum.repos.d/pgdg-redhat-all.repo old=$root$pg new=$root$pg.rpmnew
  if [ -f "$new" ] && [ -f "$old" ]; then
    if [ -e "$old.rpmsave" ]; then echo "keep $pg: $pg.rpmsave exists"
    else
      repo_merge "$old" "$new" > "$t"
      ids=$(awk '/^#hm-gone /{ next } /^[ \t]*\[[^]]+\][ \t]*$/ { s = $0; gsub(/^[ \t]*\[|\][ \t]*$/, "", s) }
                 /^enabled=1$/ { printf "%s%s", (n++ ? "," : ""), s }' "$t")
      gone=$(sed -n 's/^#hm-gone //p' "$t")
      carried=$(grep -Eic '^[[:space:]]*(exclude|excludepkgs|includepkgs)[[:space:]]*=' "$old" || true)
      why="the EL9 file, enabled as before: ${ids:-none}${gone:+; no EL9 section for $gone}"
      [ "$carried" = 0 ] || why="$why; exclude=/includepkgs= carried over"
      if [ "$fix" = fix ]; then
        cp -p "$old" "$old.rpmsave"
        grep -v '^#hm-gone ' "$t" > "$old"
        rm -f "$new"
        # the key only from a local file (the package's own), never fetched: else no import, reported
        if awk '/^[ \t]*\[/ { s = 1 } /^enabled=1$/ { e = 1 } /^[ \t]*gpgkey[ \t]*=/ && $0 !~ /=[ \t]*file:\/\// { remote = 1 }
                END { exit remote }' "$old"; then
          if LC_ALL=C dnf -y -q makecache --repo 'pgdg*' >/dev/null 2>&1; then mc="dnf makecache for pgdg ok, its key imported"
          else mc="dnf makecache --repo 'pgdg*' failed: run it by hand"; fi
        else
          mc="a pgdg gpgkey is not a local file: import the key by hand (rpm --import), then dnf makecache"
        fi
        echo "took $pg ($why; $mc; the old one: $pg.rpmsave)"
      else
        echo "take $pg ($why)"
      fi
    fi
  fi
  for f in /etc/vimrc /etc/sysconfig/sshd /etc/pam.d/login /etc/pam.d/systemd-user; do
    old=$root$f new=$root$f.rpmnew why="" tweak=""
    [ -f "$new" ] && [ -f "$old" ] || continue
    if [ -e "$old.rpmsave" ]; then echo "keep $f: $f.rpmsave exists"; continue; fi
    case $f in
      /etc/vimrc)
        why="the EL9 file"; tweak=$(grep -E '^set background=' "$old" | head -n 1 || true)
        [ -z "$tweak" ] || why="$why, $tweak kept" ;;
      /etc/sysconfig/sshd)
        { active "$new"; printf 'SSH_USE_STRONG_RNG=0\nCRYPTO_POLICY=\n'; } > "$t"
        extra=$(active "$old" | grep -vxF -f "$t" || true)
        if [ -n "$extra" ]; then echo "keep $f: sets $(printf '%s' "$extra" | paste -sd ',' -)"; continue; fi
        why="sets nothing EL9's sshd reads" ;;
      /etc/pam.d/*)
        [ "$lxc" = lxc ] || { echo "keep $f: not a container"; continue; }
        active "$new" > "$t"
        extra=$(active "$old" | grep -Ev 'pam_(console|loginuid)[.]so' | grep -vxF -f "$t" || true)
        if [ -n "$extra" ]; then echo "keep $f: its own lines $(printf '%s' "$extra" | paste -sd ',' -)"; continue; fi
        why="the EL9 file"
        if ! active "$old" | grep -q 'pam_loginuid[.]so'; then tweak=loginuid; why="$why, pam_loginuid off as before"; fi ;;
    esac
    if [ "$fix" = fix ]; then
      cp -p "$old" "$old.rpmsave"
      { if [ "$tweak" = loginuid ]; then sed -E 's/^([[:space:]]*[a-z-]+[[:space:]]+[^[:space:]]+[[:space:]]+pam_loginuid[.]so.*)$/# \1/' "$new"
        else cat "$new"; [ -z "$tweak" ] || printf '%s\n' "$tweak"; fi; } > "$old"
      rm -f "$new"
      echo "took $f ($why; the old one: $f.rpmsave)"
    else
      echo "take $f ($why)"
    fi
  done
  rm -f "$t"
}

# *.rpmnew / *.rpmsave in /etc. Written by the upgrade: ctime against the reference's ctime (rpm gives an .rpmnew
# the package's mtime, its build date, and the fallback reference /etc/os-release has one too; their ctime is when
# the upgrade wrote them, GitHub issue #266). Older ones are listed too, marked, and so is one whose file no package
# owns any more (an agent removed long ago: safe to delete).
review() {
  find "$root"/etc \( -name '*.rpmnew' -o -name '*.rpmsave' \) 2>/dev/null | sort | while IFS= read -r f; do
    notes=""
    [ -n "$(find "$f" -newercc "$1" 2>/dev/null)" ] || notes=" (before the upgrade)"
    rpm -qf --qf '%{NAME}\n' "${f%.rpm*}" >/dev/null 2>&1 || notes="$notes (no package owns it)"
    if creds "${f%.rpm*}" || creds "$f"; then notes="$notes (holds credentials)"; fi
    printf '%s%s\n' "${f#"$root"}" "$notes"
  done
}

# A file that holds credentials (GitHub issue #266: a plain diff of pgbackrest.conf put its S3 key in a transcript):
# by its name, or a setting whose name says secret, password, key, token or psk with a value. Only the match is
# reported, never a value.
secret_re='secret|passw|passphrase|psk|token|credential|api[-_]?key|access[-_]?key|private[-_]?key|[-_.]key$|^key$|pass$'
creds() {   # FILE
  [ -f "$1" ] || return 1
  case ${1##*/} in
    nsswitch.conf*) return 1 ;;   # "passwd:" there names the user database
    .pgpass|*.psk|*.pem|*.key|.my.cnf|*credentials*|*secret*|shadow|gshadow|*.keytab) return 0 ;;
  esac
  awk -v re="$secret_re" '
    /^[ \t]*[#;]/ { next }
    match($0, /^[ \t]*[A-Za-z0-9_.-]+[ \t]*[=:]/) {
      k = tolower(substr($0, RSTART, RLENGTH - 1)); gsub(/[ \t]/, "", k)
      v = substr($0, RSTART + RLENGTH); gsub(/^[ \t"\047]+|[ \t"\047]+$/, "", v)
      if (k ~ re && v != "") { hit = 1; exit } }
    END { exit !hit }' "$1" 2>/dev/null
}

redact() {   # FILE: the file with the values of credential settings (and whole lines of a key or .pgpass file) hidden
  case ${1##*/} in
    nsswitch.conf*) cat "$1"; return ;;
    .pgpass|*.psk|*.pem|*.key|*.keytab|.pgpass.rpm*|*.psk.rpm*|*.pem.rpm*|*.key.rpm*)
      sed 's/..*/<redacted line>/' "$1"; return ;;
  esac
  awk -v re="$secret_re" '
    match($0, /^[ \t]*[#;]?[ \t]*[A-Za-z0-9_.-]+[ \t]*[=:]/) {
      k = substr($0, RSTART, RLENGTH - 1); sub(/^[ \t]*[#;]?[ \t]*/, "", k); gsub(/[ \t]/, "", k)
      v = substr($0, RSTART + RLENGTH); gsub(/^[ \t]+/, "", v)
      if (tolower(k) ~ re && v != "") { print substr($0, 1, RSTART + RLENGTH - 1) " <redacted>"; next } }
    { print }' "$1"
}

rdiff() {   # FILE…: each file against its .rpmnew or .rpmsave, credential values hidden
  t=$(mktemp -d "${HM_EL_TMP:-/tmp}/hm-el-rdiff.XXXXXX")
  trap 'rm -rf "$t"' EXIT INT TERM
  for f in "$@"; do
    f=${f%.rpmnew}; f=${f%.rpmsave}
    other=""
    for o in "$root$f.rpmnew" "$root$f.rpmsave"; do [ -f "$o" ] && { other=$o; break; }; done
    if [ ! -f "$root$f" ] || [ -z "$other" ]; then echo "== $f: no .rpmnew or .rpmsave next to it"; continue; fi
    redact "$root$f" > "$t/a"; redact "$other" > "$t/b"
    echo "== $f (now) against ${other#"$root"} (values of credential settings redacted)"
    if cmp -s "$t/a" "$t/b"; then
      if cmp -s "$root$f" "$other"; then echo "(the same)"; else echo "(they differ only in redacted values)"; fi
    else
      diff -u "$t/a" "$t/b" | tail -n +3 || true
    fi
  done
}

# --- the upgrade --------------------------------------------------------------------------------------------------
prepare() {   # FROM TO VENDOR DISABLE [REMOVE [ENABLE]]
  from=$1 to=$2 ven=$3 dis=$4 drop=$(echo "${5:-}" | tr ',' ' ') enable=$(echo "${6:-}" | tr ',' ' ')
  epel=no; has_epel && epel=yes
  crb=$epel
  repos "$from" | awk -F'\t' '$2 == "powertools"' | grep -q . && crb=yes
  mods=$(modules | cut -d: -f1 | sort -u | tr '\n' ' ')
  if [ -n "${mods% }" ]; then
    # shellcheck disable=SC2086
    dnf -y -q module reset $mods && printf 'done\tmodule reset\t%s\n' "${mods% }"
  fi
  # the streams the dry run kept or the user chose: enabled as the dry run had them (no dnf call: its repositories
  # are still FROM's, which may not have a TO stream)
  if [ -n "$enable" ]; then
    for s in $enable; do module_file "$root/etc/dnf/modules.d" "${s%%:*}" "${s#*:}"; done
    printf 'done\tmodule enable\t%s\n' "$enable"
  fi
  p=$(python39)
  if [ -n "$p" ]; then
    # shellcheck disable=SC2086
    rpm -e $p && printf 'done\tremoved\t%s\n' "$p"
  fi
  if rpm -q iptables-ebtables >/dev/null 2>&1; then
    rpm -e --nodeps iptables-ebtables && printf 'done\tremoved\tiptables-ebtables (--nodeps)\n'
  fi
  gone=""   # SHA-1 signed packages accepted for removal (el_allow_remove): TO's rpm could not see them any more
  for p in $drop; do rpm -q "$p" >/dev/null 2>&1 && gone="$gone $p"; done
  if [ -n "$gone" ]; then
    # shellcheck disable=SC2086
    rpm -e $gone && printf 'done\tremoved\t%s\n' "${gone# }"
  fi
  if [ "$(rpm -q --qf '%{VERSION}' "$ven-release" 2>/dev/null | cut -d. -f1)" != "$to" ]; then
    tmp=$(mktemp -d "${HM_EL_TMP:-/var/tmp}/hm-el-release.XXXXXX")
    trap 'rm -rf "$tmp"' EXIT INT TERM
    # every repository, the disabled ones too: their release packages (RPM Fusion) are swapped all the same
    targetrepos "$from" "$to" "$ven" "" "$tmp/repos.d"
    pkgs="$ven-release $ven-repos $ven-gpg-keys"
    [ $epel = yes ] && pkgs="$pkgs epel-release"
    third=$(third_release | tr '\n' ' ')
    # shellcheck disable=SC2086
    # --nogpgcheck as in the dry run: the fresh persistdir has no repository key a repo_gpgcheck=1 repository (pgdg)
    # could check its metadata with; only URLs are read here, and rpm -U checks the packages' own signatures
    LC_ALL=C dnf -q --releasever="$to" --setopt=reposdir="$tmp/repos.d" --setopt=cachedir="$tmp/cache" \
      --setopt=persistdir="$tmp/persist" --setopt=skip_if_unavailable=True --noplugins --nogpgcheck \
      repoquery --latest-limit=1 --location $pkgs $third > "$tmp/urls"
    grep -q "/$ven-release-$to" "$tmp/urls" || { echo "no $ven-release $to found in the $to repositories" >&2; exit 1; }
    for p in $third; do
      grep -q "/$p-$to[-.]" "$tmp/urls" || { echo "no $p $to found in the $to repositories (RPM Fusion)" >&2; exit 1; }
    done
    while read -r u; do
      case $u in http*://*) curl -fsSL -o "$tmp/${u##*/}" "$u" ;; esac
    done < "$tmp/urls"
    rpm -Uvh --replacepkgs "$tmp"/*.rpm
    printf 'done\tswapped\t%s\n' "$(cd "$tmp" && ls ./*.rpm | sed 's#^\./##' | tr '\n' ' ')"
  fi
  for f in "$repodir"/*.repo; do
    [ -f "$f" ] && [ "$(file_kind "$f")" = third ] || continue
    rewrite_file "$from" "$to" "$f" > "$f.hm-new"
    rw=no off=no
    cmp -s "$f" "$f.hm-new" || rw=yes
    if [ -n "$dis" ]; then
      disable_sections "$dis" "$f.hm-new" > "$f.hm-new2"
      cmp -s "$f.hm-new" "$f.hm-new2" || off=yes
      mv "$f.hm-new2" "$f.hm-new"
    fi
    if [ $rw = no ] && [ $off = no ]; then rm -f "$f.hm-new"; continue; fi
    [ -e "$f.hm-el$from" ] || cp -p "$f" "$f.hm-el$from"
    cat "$f.hm-new" > "$f" && rm -f "$f.hm-new"
    [ $rw = no ] || printf 'done\trewritten\t%s\n' "${f#"$root"}"
    [ $off = no ] || printf 'done\tdisabled\t%s\n' "${f#"$root"}"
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
  # a vendor's FROM release package (zabbix-release …el8): with its repository rewritten to TO, distro-sync would
  # upgrade it and its TO package would replace a repository file a role edits in place (GitHub issue #266)
  rel=$(releasepkgs "$from" | cut -f1 | tr '\n' ' ')
  if [ -n "${rel% }" ]; then
    # shellcheck disable=SC2086
    rpm -e --justdb --nodeps $rel && printf 'done\tdropped from the rpm database, its files kept\t%s\n' "${rel% }"
  fi
  dnf -q clean all >/dev/null 2>&1 || true
}

sync() {   # TO LOG [PKG…]
  to=$1 log=$2; shift 2
  exec > "$log" 2>&1   # truncated: a re-run after a failed transaction test starts a clean log
  echo "homelab-manager: distro-sync to EL$to started $(date '+%F %T')"
  dnf -y --releasever="$to" --allowerasing --setopt=deltarpm=false --exclude='iptables-legacy*' distro-sync
  echo "homelab-manager: distro-sync finished $(date '+%F %T')"
  # the host is on TO from here; /run is emptied by the restart, so the marker says "synced, not restarted yet" and
  # a failure below lets the next run resume (GitHub issue #266)
  mkdir -p "$root/run" && : > "$root/run/hm-dist-upgrade.synced"
  finish_steps "$to" "$@"
}

# after distro-sync: the EL8 rpm database (bdb) is read-only for EL9's rpm, so it is converted to sqlite before any
# other transaction, then the compat packages (GitHub issue #266: a compat install first failed with bdb_ro)
finish_steps() {   # TO [PKG…]
  to=$1; shift
  echo "homelab-manager: step rpm --rebuilddb"
  rpm --rebuilddb || { echo "homelab-manager: failed rpm --rebuilddb"; exit 1; }
  if [ $# -gt 0 ]; then
    echo "homelab-manager: step compat packages $*"
    dnf -y --releasever="$to" --exclude='iptables-legacy*' install "$@" ||
      { echo "homelab-manager: failed compat packages $*"; exit 1; }
  fi
  echo "homelab-manager: upgrade steps finished $(date '+%F %T')"
}

finish() {   # TO LOG [PKG…]: the steps after distro-sync again (a run that resumes a synced host), appended to LOG
  to=$1 log=$2; shift 2
  exec >> "$log" 2>&1
  echo "homelab-manager: resumed after distro-sync $(date '+%F %T')"
  finish_steps "$to" "$@"
}

leapp_run() {   # preupgrade|upgrade LOG
  exec > "$2" 2>&1
  echo "homelab-manager: leapp $1 started $(date '+%F %T')"
  leapp "$1"
  echo "homelab-manager: leapp $1 finished $(date '+%F %T')"
}

# --- leapp (VMs): a leapp-upgrade build that reads the vendor's data ------------------------------------------------
# leapp-repository reads /etc/leapp/files/repomap.json only when its version_format equals RepoMapData.VERSION_FORMAT
# (repomaputils.py); ELevate's newest leapp-upgrade can be ahead of the vendor's leapp-data (0.25.0 wants 2.0.0,
# leapp-data-rocky 0.9-10 has 1.2.1), and leapp preupgrade then stops at the repository mapping (GitHub issue #266).
leapp_format() { sed -n "s/^[[:space:]]*VERSION_FORMAT[[:space:]]*=[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/p" | head -n 1; }
leappfit() {   # FROM TO VENDOR EVR|-
  pkg=leapp-upgrade-el$1toel$2
  dnf -y install "leapp-data-$3" >&2
  map=$root/etc/leapp/files/repomap.json
  data=$(sed -n 's/.*"version_format"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$map" 2>/dev/null | head -n 1 || true)
  [ -n "$data" ] || { echo "nodata $map"; return 3; }
  have=$(rpm -q --qf '%{EPOCH}:%{VERSION}-%{RELEASE}\n' "$pkg" 2>/dev/null | grep -v 'not installed' |
         sed 's/^(none)://' | head -n 1 || true)
  if [ "$4" != - ]; then
    cands=$4
  else   # the newest first; most releases are a step or two apart
    cands=$(dnf -q repoquery --qf '%{epoch}:%{version}-%{release}' "$pkg" 2>/dev/null | sed 's/^0://' | sort -urV |
            head -n 12 || true)
    # the installed build too: an excludepkgs= in the repository hides it from repoquery (GitHub issue #266)
    if [ -n "$have" ]; then
      case " $(echo $cands) " in *" $have "*) ;; *) cands=$(printf '%s\n' $cands "$have" | sort -urV) ;; esac
    fi
  fi
  t=$(mktemp -d "${HM_EL_TMP:-/tmp}/hm-el-leapp.XXXXXX")
  trap 'rm -rf "$t"' EXIT INT TERM
  tried="" pick=""
  for evr in $cands; do
    fmt=""
    if [ "$evr" = "$have" ]; then
      f=$(rpm -ql "$pkg" 2>/dev/null | grep '/system_upgrade/common/libraries/repomaputils\.py$' | head -n 1 || true)
      [ -z "$f" ] || fmt=$(leapp_format < "$root$f" || true)
    else
      rm -f "$t"/*.rpm
      dnf -q download --destdir "$t" "$pkg-$evr" >&2 || true
      for r in "$t"/*.rpm; do
        [ -f "$r" ] || continue
        fmt=$(rpm2cpio "$r" | cpio -i --quiet --to-stdout '*/system_upgrade/common/libraries/repomaputils.py' 2>/dev/null |
              leapp_format || true)
      done
    fi
    tried="$tried $evr=${fmt:-?}"
    # a pinned build (leapp_upgrade_version) whose format can't be read is taken as it is
    if [ "$fmt" = "$data" ] || { [ "$4" != - ] && [ -z "$fmt" ]; }; then pick=$evr; break; fi
  done
  [ -n "$pick" ] || { echo "nomatch $data$tried"; return 3; }
  if [ "$pick" = "$have" ]; then echo "kept $pick $data"; return 0; fi
  if [ -n "$have" ] && [ "$(printf '%s\n%s\n' "$pick" "$have" | sort -V | head -n 1)" = "$pick" ]; then
    dnf -y downgrade "$pkg-$pick" "$pkg-deps-$pick" >&2
  else
    dnf -y install "$pkg-$pick" "$pkg-deps-$pick" >&2
  fi
  echo "installed $pick $data"
}

# leapp adds its own packages to dnf.conf's exclude= after the upgrade, so dnf can't remove them (GitHub issue #266)
leappexclude() {   # [fix]: exclude <name>… of leapp's names there; fix takes them out, keeping the other names
  f=$root/etc/dnf/dnf.conf
  [ -f "$f" ] || return 0
  t=$(mktemp "${HM_EL_TMP:-/tmp}/hm-el-dnfconf.XXXXXX")
  trap 'rm -f "$t"' EXIT INT TERM
  found=$(awk -v out="$t" '
    match($0, /^[ \t]*(exclude|excludepkgs)[ \t]*=[ \t]*/) {
      key = substr($0, 1, RLENGTH); n = split(substr($0, RLENGTH + 1), w, /[ ,\t]+/); keep = ""
      for (i = 1; i <= n; i++) {
        if (w[i] == "") continue
        if (w[i] ~ /^(snactor|leapp|python3-leapp|leapp-.*)$/) { found = found " " w[i]; continue }
        keep = keep (keep == "" ? "" : ",") w[i]
      }
      if (keep != "") print key keep > out
      next
    }
    { print > out }
    END { if (found != "") print "exclude" found }' "$f")
  [ -n "$found" ] || return 0
  echo "$found"
  if [ "${1:-}" = fix ]; then cat "$t" > "$f"; fi
}

# leapp sets SELinux to permissive for the upgrade and leaves it so (GitHub issue #266); the mode before is in the
# backup (BACKUP.selinux) or, for an older backup, leapp's report saying it would set permissive
selinux() {   # BACKUP [fix]: nothing when the mode is as before; permissive <now> <config> <denials since boot|?>;
              # fix with no denials: restored <now> <config>
  cfg=$root/etc/selinux/config
  command -v getenforce >/dev/null 2>&1 || return 0
  now=$(getenforce 2>/dev/null | tr 'A-Z' 'a-z' || true)
  conf=$(sed -n 's/^[[:space:]]*SELINUX=[[:space:]]*//p' "$cfg" 2>/dev/null | head -n 1 | tr 'A-Z' 'a-z' || true)
  before=""
  [ ! -f "$1.selinux" ] || before=$(tr 'A-Z' 'a-z' < "$1.selinux")
  if [ -z "$before" ] && grep -q 'SElinux will be set to permissive mode' "$root/var/log/leapp/leapp-report.json" 2>/dev/null; then
    before=enforcing
  fi
  [ "$before" = enforcing ] || return 0
  [ "$now" = enforcing ] && [ "$conf" = enforcing ] && return 0
  t=$(mktemp "${HM_EL_TMP:-/tmp}/hm-el-selinux.XXXXXX")
  trap 'rm -f "$t"' EXIT INT TERM
  denials="?"
  if command -v ausearch >/dev/null 2>&1; then
    # leapp's own finishing step on the first boot (comm leapp3, (leapp3)) is not the system's: left out, counted
    # apart; the others grouped by process, source and target context and class (GitHub issue #266)
    ausearch -m AVC,USER_AVC -ts boot 2>/dev/null | awk '
      function f(k,   v) { if (match($0, " " k "=[^ ]+")) { v = substr($0, RSTART + length(k) + 2, RLENGTH - length(k) - 2); gsub(/"/, "", v); gsub(/\047/, "", v); return v } return "-" }
      /^type=(AVC|USER_AVC) / {
        c = f("comm"); if (c ~ /^[(]?leapp[0-9]*[)]?$/) { leapp++; next }
        n++; g[c " " f("scontext") " " f("tcontext") " " f("tclass")]++ }
      END { print "count " n + 0 " " leapp + 0; for (k in g) print "denial " g[k] " " k }' > "$t"
    denials=$(awk '$1 == "count" { print $2 }' "$t")
  fi
  leapp=$(awk '$1 == "count" { print $3 }' "$t")
  if [ "${2:-}" = fix ] && [ "$denials" = 0 ]; then
    sed 's/^[[:space:]]*SELINUX=.*/SELINUX=enforcing/' "$cfg" > "$t" && cat "$t" > "$cfg"
    [ "$now" = enforcing ] || setenforce 1
    echo "restored $now $conf ${leapp:-0}"
  else
    echo "permissive $now $conf $denials ${leapp:-0}"
    grep '^denial ' "$t" | sort -k2,2nr | head -n 10 || true
  fi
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

# the FROM release packages of third-party repositories: their files (repository files the run rewrote, the keys,
# a file a role edits in place) must stay, so the clean-up drops only the package from the rpm database
releasepkgs() {   # FROM
  vis=$(visible)
  built_for "$1" | cut -f1 | while read -r n; do
    case $vis in *" $n "*) ;; *) continue ;; esac
    files=$(rpm -ql "$n" 2>/dev/null | grep -E '^/etc/(yum[.]repos[.]d/.*[.]repo|pki/rpm-gpg/.*)$' || true)
    printf '%s\n' "$files" | grep -q '^/etc/yum[.]repos[.]d/' || continue
    # third-party only: the distribution's and EPEL's release packages are swapped for TO by prepare
    third=1
    for f in $(printf '%s\n' "$files" | grep '[.]repo$'); do [ "$(file_kind "$f")" = third ] || third=0; done
    [ "$third" = 1 ] || continue
    LC_ALL=C rpm -e --test "$n" >/dev/null 2>&1 || continue
    printf '%s\t%s\n' "$n" "$(printf '%s\n' "$files" | tr '\n' ' ' | sed 's/ $//')"
  done
}

# the URL of each enabled third-party repository before (the backup, with prepare's rewrite applied) and now: a
# vendor's TO release package can replace a repository file a role wrote (zabbix 8.0 → 7.2, GitHub issue #266)
repochanges() {   # BACKUP FROM TO
  [ -f "$1.tar.gz" ] || return 0
  t=$(mktemp -d "${HM_EL_TMP:-/tmp}/hm-el-repos.XXXXXX")
  trap 'rm -rf "$t"' EXIT INT TERM
  tar -C "$t" -xzf "$1.tar.gz" etc/yum.repos.d 2>/dev/null || return 0
  for f in "$t"/etc/yum.repos.d/*.repo; do
    [ -f "$f" ] && [ "$(file_kind "$repodir/${f##*/}")" = third ] || continue
    rewrite_file "$2" "$3" "$f" > "$f.to"
    sections "$f.to"
  done > "$t/before"
  for f in "$repodir"/*.repo; do
    [ -f "$f" ] && [ "$(file_kind "$f")" = third ] || continue
    sections "$f"
  done > "$t/now"
  awk -F'\t' 'NR == FNR { b[$1] = $2; next } ($1 in b) && b[$1] != $2 { print $1 "\t" b[$1] "\t" $2 }' "$t/before" "$t/now"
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
  hidden) hidden ;;
  removed) [ $# -ge 1 ] || usage; removed "$@" ;;
  removable) [ $# -ge 2 ] || usage; removable "$@" ;;
  releasepkgs) [ $# -ge 1 ] || usage; releasepkgs "$1" ;;
  repochanges) [ $# -ge 3 ] || usage; repochanges "$@" ;;
  dropset) [ $# -ge 2 ] || usage; dropset "$@" ;;
  review) [ $# -ge 1 ] || usage; review "$1" ;;
  settle) [ $# -ge 1 ] || usage; settle "$@" ;;
  prepare) [ $# -ge 4 ] || usage; prepare "$@" ;;
  sync) [ $# -ge 2 ] || usage; sync "$@" ;;
  finish) [ $# -ge 2 ] || usage; finish "$@" ;;
  rdiff) [ $# -ge 1 ] || usage; rdiff "$@" ;;
  leapp) [ $# -ge 2 ] || usage; case $1 in preupgrade|upgrade) leapp_run "$@" ;; *) usage ;; esac ;;
  leappfit) [ $# -ge 4 ] || usage; leappfit "$@" ;;
  leappexclude) leappexclude "$@" ;;
  selinux) [ $# -ge 1 ] || usage; selinux "$@" ;;
  *) usage ;;
esac
