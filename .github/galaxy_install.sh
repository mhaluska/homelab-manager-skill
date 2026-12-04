#!/usr/bin/env bash
# CI: `ansible-galaxy collection install "$@"`, without the response cache and up to three tries, because Galaxy
# now and then answers a version lookup with a page that has no results (seen for community.windows, a devsec
# dependency), which fails the whole job.
set -u
for try in 1 2 3; do
  ansible-galaxy collection install --no-cache "$@" && exit 0
  echo "ansible-galaxy failed (try $try of 3)" >&2
  [ "$try" -lt 3 ] && sleep $((try * 20))
done
exit 1
