#!/bin/sh
# The Debian release upgrade itself (GitHub issues #84, #261): dist-upgrade-debian.yml copies it to
# /root/hm-dist-upgrade.sh and runs it in the transient unit hm-dist-upgrade (`systemd-run … /bin/sh <file>`, so the
# unit's command line holds no shell code for systemd to escape). Safe to run again, by hand too: it first finishes
# what an interrupted run left (dpkg --configure -a, apt-get -f install), then the minimal and the full upgrade.
# Local configuration is kept (--force-confold), the maintainer's version saved as *.dpkg-dist. needrestart only
# lists (it would restart this very unit and kill dpkg mid-transaction); the reboot follows anyway.
set -eu
export DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none NEEDRESTART_SUSPEND=1 NEEDRESTART_MODE=l
o='-y -q -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef'
dpkg --force-confold --force-confdef --configure -a
apt-get $o -f install
apt-get $o upgrade --without-new-pkgs
apt-get $o full-upgrade
