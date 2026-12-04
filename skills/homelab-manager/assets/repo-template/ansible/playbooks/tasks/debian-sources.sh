#!/bin/sh
# APT sources and pins for dist-upgrade-debian.yml (GitHub issues #84, #262, #264). POSIX sh and awk (mawk, BSD awk).
#
#   debian-sources.sh list    FROM [MIRRORS]     one line per active entry: <file> TAB <kind> TAB <suites> TAB <uris>
#   debian-sources.sh pins                       active pin files (/etc/apt/preferences, preferences.d/*)
#   debian-sources.sh rewrite FROM TO [MIRRORS]  Debian entries of release FROM move to TO
#   debian-sources.sh disable FROM [MIRRORS]     foreign entries and pins are switched off (reversible)
#   debian-sources.sh probe   FROM TO [MIRRORS]  one line per active foreign entry (reads only):
#       <file> TAB <verdict> TAB <suites> TAB <uris> TAB <new suites> TAB <new uris> TAB <keyring> TAB <packages>
#   debian-sources.sh upgrade FROM TO [MIRRORS] [disable|keep]   foreign entries found for TO are rewritten, the
#       missing ones switched off (disable, the default) or left as they are (keep); so are pin files naming FROM
#   debian-sources.sh foreign-pkgs FROM [MIRRORS]   installed packages whose installed version only foreign entries
#       offer: <package> TAB <version> TAB <repository URI> TAB <suite>
#
# kind: debian — a Debian archive (a URI containing debian.org, or starting with one of MIRRORS, space-separated
# URI prefixes of local mirrors or caches) with a suite of release FROM (FROM, FROM-updates, FROM-security,
# FROM/updates, FROM-backports, FROM-proposed-updates); foreign — anything else: third-party repositories, other
# releases (stable, testing, sid, …). Only debian entries are rewritten; a release upgrade with foreign entries
# active is refused unless they are upgraded, disabled or kept on purpose.
# probe verdicts: upgrade — every suite naming FROM (bookworm, bookworm-pgdg, bookworm/mongodb-org/8.0) has a
# repository for TO (<uri>/dists/<suite>/InRelease, else Release, fetched with apt-helper: apt's proxy and
# authentication); missing — one of them has none; agnostic — no suite names FROM (stable, flat repositories):
# left alone. <packages>: installed only from this entry (comma-separated, - for none). The known-repo map below
# is applied before the probe; <keyring> names a package the new URI needs (- for none).
# disable comments a one-line entry out with "#hm-disabled " and adds the lines "#hm-disabled" and "Enabled: no"
# to a deb822 stanza; pin files get the suffix .hm-disabled. Undo: remove those markers (references/patching.md).
# HM_APT_ROOT (default /etc/apt) and HM_APT_HELPER (default /usr/lib/apt/apt-helper) let tests run it on a copy.
set -eu
mode=${1:-}
root=${HM_APT_ROOT:-/etc/apt}
helper=${HM_APT_HELPER:-/usr/lib/apt/apt-helper}
fallback=disable
usage() { echo "usage: $0 list|pins|rewrite|disable|probe|upgrade|foreign-pkgs …" >&2; exit 2; }
case $mode in
  list|disable|foreign-pkgs) [ $# -ge 2 ] || usage; from=$2; to=; mirrors=${3:-} ;;
  rewrite|probe) [ $# -ge 3 ] || usage; from=$2; to=$3; mirrors=${4:-} ;;
  upgrade) [ $# -ge 3 ] || usage; from=$2; to=$3; mirrors=${4:-}; fallback=${5:-disable} ;;
  pins) from=; to=; mirrors= ;;
  *) usage ;;
esac
case $fallback in disable|keep) ;; *) usage ;; esac

# Known-repo map (GitHub issue #264): third-party repositories that moved for a release. Rows separated by ";":
# OLD NEW SINCE KEYRING — OLD and NEW are URIs without the scheme; from release SINCE on an entry for OLD is
# probed and rewritten as NEW (same scheme); KEYRING: a package to install for NEW's signing key (- for none).
known_repos='archive.raspberrypi.org/debian archive.raspberrypi.com/debian trixie -'
releases='buster bullseye bookworm trixie forky duke'

tab=$(printf '\t')
tmpd=
case $mode in probe|upgrade|foreign-pkgs)
  tmpd=$(mktemp -d)
  trap 'rm -rf "$tmpd"' EXIT ;;
esac

if [ "$mode" = pins ] || [ "$mode" = disable ] || [ "$mode" = upgrade ]; then
  for f in "$root/preferences" "$root"/preferences.d/*; do
    [ -f "$f" ] || continue
    case $f in *.hm-disabled|*.dpkg-*|*.ucf-*|*~) continue ;; esac
    grep -q '^[[:space:]]*Pin' "$f" || continue
    case $mode in
      pins) echo "$f" ;;
      disable) mv "$f" "$f.hm-disabled" ;;
      upgrade)   # only pins naming the old release; the others don't depend on it
        if [ "$fallback" = disable ] && grep -qw "$from" "$f"; then mv "$f" "$f.hm-disabled"; echo "disabled pin file $f"; fi ;;
    esac
  done
  [ "$mode" = pins ] && exit 0
fi

# shared awk: is_debian(uris) and kind(uris, suites)
common='
function is_debian(uris,   n, i, j, u, m, k) {
  n = split(uris, u, " ")
  if (n == 0) return 0
  k = split(mirrors, m, " ")
  for (i = 1; i <= n; i++) {
    if (u[i] ~ /debian\.org/) continue
    ok = 0
    for (j = 1; j <= k; j++) if (index(u[i], m[j]) == 1) ok = 1
    if (!ok) return 0
  }
  return 1
}
function base(s) { sub(/[-\/].*$/, "", s); return s }
function kind(uris, suites,   n, i, s) {
  if (!is_debian(uris)) return "foreign"
  n = split(suites, s, " ")
  if (n == 0) return "foreign"
  for (i = 1; i <= n; i++) if (base(s[i]) != from) return "foreign"
  return "debian"
}
function newsuite(s,   rest) {
  rest = substr(s, length(from) + 1)
  if (from == "buster" && rest == "/updates") rest = "-security"   # the security suite was renamed in bullseye
  return to rest
}
'

# probe awk: judge(uris, suites) sets newuris, newsuites, keyring and pkgs and returns the verdict
probe_fns='
function rank(r,   n, a, i) { n = split(releases, a, " "); for (i = 1; i <= n; i++) if (a[i] == r) return i; return 0 }
function normuri(u) { sub(/\/+$/, "", u); return u }
function mapuri(u,   n, rows, i, f, sch, rest, slash) {
  mapkey = "-"
  if (!match(u, /^[A-Za-z0-9+.-]+:\/\//)) return u
  sch = substr(u, 1, RLENGTH); rest = substr(u, RLENGTH + 1)
  slash = (rest ~ /\/$/) ? "/" : ""; sub(/\/+$/, "", rest)
  n = split(known, rows, ";")
  for (i = 1; i <= n; i++) {
    if (split(rows[i], f, " ") < 3) continue
    if (f[1] == rest && rank(to) > 0 && rank(to) >= rank(f[3])) { mapkey = (f[4] == "" ? "-" : f[4]); return sch f[2] slash }
  }
  return u
}
function fetch(url,   q) {
  q = "\047"; nfetch++
  return system(q helper q " download-file " q url q " " q tmpd "/r" nfetch q " >/dev/null 2>&1") == 0
}
function found(u, s,   url) {
  url = normuri(u) "/dists/" s
  if (url in seen) return seen[url]
  if (index(url, "\047")) return seen[url] = 0   # no quote can reach the shell
  return seen[url] = (fetch(url "/InRelease") || fetch(url "/Release"))
}
function judge(uris, suites,   nu, U, ns, S, i, j, hit, good, m, k) {
  nu = split(uris, U, " "); ns = split(suites, S, " ")
  hit = 0; good = 1; newuris = ""; newsuites = ""; keyring = "-"; pkgs = ""
  for (j = 1; j <= ns; j++) {
    if (base(S[j]) == from) { hit = 1; newsuites = newsuites (j > 1 ? " " : "") newsuite(S[j]) }
    else newsuites = newsuites (j > 1 ? " " : "") S[j]
  }
  for (i = 1; i <= nu; i++) {
    m = hit ? mapuri(U[i]) : U[i]
    if (hit && mapkey != "-") keyring = mapkey
    newuris = newuris (i > 1 ? " " : "") m
    for (j = 1; j <= ns; j++) {
      k = normuri(U[i]) " " S[j]
      if (k in P) pkgs = pkgs (pkgs == "" ? "" : ",") P[k]
      if (base(S[j]) == from && !found(m, newsuite(S[j]))) good = 0
    }
  }
  if (pkgs == "") pkgs = "-"
  if (!hit) return "agnostic"
  return good ? "upgrade" : "missing"
}
BEGIN {
  if (pkgfile != "") while ((getline line < pkgfile) > 0) {
    split(line, a, "\t"); k = normuri(a[3]) " " a[4]
    if (k in P) P[k] = P[k] "," a[1]; else P[k] = a[1]   # not one expression: mawk creates P[k] first
  }
}
'

# one-line format: deb [options] URI SUITE COMPONENTS…
list_awk="$common$probe_fns"'
{
  line = $0
  if (line !~ /^[ \t]*deb(-src)?[ \t]/) { print; next }
  l = line; sub(/\[[^]]*\]/, "", l); split(l, f, /[ \t]+/)
  if (f[1] == "") { uri = f[3]; suite = f[4] } else { uri = f[2]; suite = f[3] }
  k = kind(uri, suite)
  if (mode == "list") { printf "%s\t%s\t%s\t%s\n", FILENAME, k, suite, uri > "/dev/stderr"; print; next }
  if (mode == "probe") {
    if (k == "foreign") {
      v = judge(uri, suite)
      printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", FILENAME, v, suite, uri, newsuites, newuris, keyring, pkgs > "/dev/stderr"
    }
    print; next
  }
  if (mode == "disable" && k == "foreign") { print "#hm-disabled " line; next }
  if (mode == "upgrade" && k == "foreign") {
    v = judge(uri, suite)
    if (v == "upgrade") {
      p = index(line, uri); line = substr(line, 1, p - 1) newuris substr(line, p + length(uri))
      head = substr(line, 1, p + length(newuris) - 1); rest = substr(line, p + length(newuris))
      q = index(rest, suite)
      line = head substr(rest, 1, q - 1) newsuites substr(rest, q + length(suite))
      print FILENAME ": " uri " " suite " -> " newuris " " newsuites >> report
    } else if (v == "missing" && fallback == "disable") {
      print FILENAME ": " uri " " suite " (no " to " repository)" >> disabled
      print "#hm-disabled " line; next
    }
  }
  if (mode == "rewrite" && k == "debian") {
    p = index(line, uri) + length(uri); head = substr(line, 1, p - 1); rest = substr(line, p)
    q = index(rest, suite)
    line = head substr(rest, 1, q - 1) newsuite(suite) substr(rest, q + length(suite))
    if (to == "bookworm" && line ~ /[ \t]non-free([ \t]|$)/ && line !~ /non-free-firmware/) line = line " non-free-firmware"
  }
  print line
}'

# deb822 format: stanzas separated by blank lines, fields Types/URIs/Suites/Components/Enabled
deb822_awk="$common$probe_fns"'
BEGIN { RS = ""; ORS = "\n\n" }
{
  n = split($0, L, "\n"); uris = ""; suites = ""; enabled = 1
  for (i = 1; i <= n; i++) {
    if (L[i] ~ /^URIs:/) { uris = L[i]; sub(/^URIs:[ \t]*/, "", uris) }
    if (L[i] ~ /^Suites:/) { suites = L[i]; sub(/^Suites:[ \t]*/, "", suites) }
    if (L[i] ~ /^Enabled:[ \t]*no/) enabled = 0
  }
  if (!enabled || uris == "") { print; next }
  k = kind(uris, suites)
  if (mode == "list") { printf "%s\t%s\t%s\t%s\n", FILENAME, k, suites, uris > "/dev/stderr"; print; next }
  if (mode == "probe") {
    if (k == "foreign") {
      v = judge(uris, suites)
      printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", FILENAME, v, suites, uris, newsuites, newuris, keyring, pkgs > "/dev/stderr"
    }
    print; next
  }
  if (mode == "disable" && k == "foreign") { print $0 "\n#hm-disabled\nEnabled: no"; next }
  if (mode == "upgrade" && k == "foreign") {
    v = judge(uris, suites)
    if (v == "upgrade") {
      out = ""
      for (i = 1; i <= n; i++) {
        l = L[i]
        if (l ~ /^URIs:/) l = "URIs: " newuris
        if (l ~ /^Suites:/) l = "Suites: " newsuites
        out = out (i > 1 ? "\n" : "") l
      }
      print FILENAME ": " uris " " suites " -> " newuris " " newsuites >> report
      print out; next
    }
    if (v == "missing" && fallback == "disable") {
      print FILENAME ": " uris " " suites " (no " to " repository)" >> disabled
      print $0 "\n#hm-disabled\nEnabled: no"; next
    }
  }
  if (mode == "rewrite" && k == "debian") {
    out = ""
    for (i = 1; i <= n; i++) {
      l = L[i]
      if (l ~ /^Suites:/) {
        m = split(suites, s, /[ \t]+/); l = "Suites:"
        for (j = 1; j <= m; j++) l = l " " newsuite(s[j])
      }
      if (to == "bookworm" && l ~ /^Components:/ && l ~ /[ \t]non-free([ \t]|$)/ && l !~ /non-free-firmware/) l = l " non-free-firmware"
      out = out (i > 1 ? "\n" : "") l
    }
    print out; next
  }
  print
}'

# installed packages and where their installed version comes from (apt's own index of the package lists)
foreign_pkgs() {
  : > "$tmpd/origins"
  apt-get indextargets --format "\$(FILENAME)$tab\$(REPO_URI)$tab\$(RELEASE)" 'Created-By: Packages' \
    > "$tmpd/targets" 2>/dev/null || true
  while IFS="$tab" read -r file uri suite; do
    [ -f "$file" ] || continue
    k=$(awk -v from="$from" -v mirrors="$mirrors" -v u="$uri" -v s="$suite" "$common"'BEGIN { print kind(u, s) }')
    "$helper" cat-file "$file" 2>/dev/null | awk -v k="$k" -v u="$uri" -v s="$suite" \
      '/^Package:/ { p = $2 } /^Version:/ { printf "%s\t%s\t%s\t%s\t%s\n", p, $2, k, u, s }' >> "$tmpd/origins"
  done < "$tmpd/targets"
  dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n' 2>/dev/null > "$tmpd/installed" || true
  awk -F '\t' '
    FILENAME == ARGV[1] { if ($1 ~ /^[ih]i/) inst[$2 SUBSEP $3] = 1; next }
    {
      key = $1 SUBSEP $2
      if (!(key in inst)) next
      if ($3 == "debian") deb[key] = 1
      else if (!(key in org)) org[key] = $4 "\t" $5
    }
    END { for (key in org) if (!(key in deb)) { split(key, a, SUBSEP); printf "%s\t%s\t%s\n", a[1], a[2], org[key] } }
  ' "$tmpd/installed" "$tmpd/origins" | sort > "$tmpd/pkgs"
}

if [ "$mode" = foreign-pkgs ]; then foreign_pkgs; cat "$tmpd/pkgs"; exit 0; fi
pkgfile=
if [ "$mode" = probe ]; then foreign_pkgs; pkgfile=$tmpd/pkgs; fi
report=/dev/null; disabled=/dev/null
if [ -n "$tmpd" ]; then report=$tmpd/upgraded; disabled=$tmpd/disabled; fi

for f in "$root/sources.list" "$root"/sources.list.d/*.list "$root"/sources.list.d/*.sources; do
  [ -f "$f" ] || continue
  case $f in *.sources) prog=$deb822_awk ;; *) prog=$list_awk ;; esac
  tmp="$f.hm-new"
  set -- -v from="$from" -v to="$to" -v mirrors="$mirrors" -v known="$known_repos" -v releases="$releases" \
         -v helper="$helper" -v tmpd="${tmpd:-/nonexistent}" -v pkgfile="$pkgfile" -v fallback="$fallback" \
         -v report="$report" -v disabled="$disabled"
  if [ "$mode" = list ] || [ "$mode" = probe ]; then
    awk -v mode="$mode" "$@" "$prog" "$f" 2>&1 >/dev/null
    continue
  fi
  awk -v mode="$mode" "$@" "$prog" "$f" > "$tmp"
  case $f in *.sources) printf '%s\n' "$(cat "$tmp")" > "$tmp.2" && mv "$tmp.2" "$tmp" ;; esac   # one final newline
  if cmp -s "$f" "$tmp"; then rm -f "$tmp"; else cat "$tmp" > "$f"; rm -f "$tmp"; echo "changed $f"; fi
done
if [ "$mode" = upgrade ]; then
  [ -f "$tmpd/upgraded" ] && sed 's/^/upgraded /' "$tmpd/upgraded"
  [ -f "$tmpd/disabled" ] && sed 's/^/disabled /' "$tmpd/disabled"
fi
exit 0
