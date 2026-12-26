#!/bin/sh
# CI runners on this host and the jobs they run now (GitHub issue #367), for tasks/ci-jobs.yml:
#   ci-jobs.sh check          read-only, one line per finding:
#                               job <what runs>     a CI job that a reboot would kill
#                               runner <service>    the systemd unit of a runner that runs here
#                               note <text>         what could not be checked or stopped
#   ci-jobs.sh stop           the same; with no job running it also stops the runner services, so that they take no
#                             new job before the reboot: stopped <unit>. Only enabled system units (the boot
#                             starts them again); others are a note. A GitLab runner is first asked to finish
#                             (SIGQUIT: no new jobs, exit after the current ones), because it still has work when no
#                             container shows it: while it pulls a job's images, and while it sends the result. As
#                             long as it is there, that is a job line; call it again.
#   ci-jobs.sh start UNIT…    starts them again (the reboot didn't happen)
# Jobs it sees:
#   GitLab           containers runner-…-project-N-concurrent-N… (Docker executor), and child processes of
#                    `gitlab-runner run` (shell and custom executors; an idle runner has none)
#   GitHub Actions   Runner.Worker, which the runner starts for each job
#   Forgejo, Gitea   containers FORGEJO-ACTIONS-TASK-N… / GITEA-ACTIONS-TASK-N…, and child processes of the
#                    runner's daemon (jobs that run on the host itself)
# Not seen: jobs a runner here only controls from afar (GitLab's ssh, kubernetes and autoscaling executors).
# A host without a runner costs one pass over /proc, one `docker ps` and one `systemctl list-units`.
mode=${1:-check}
root=${HM_CI_ROOT:-}   # tests: a directory standing in for /
if [ "$mode" = start ]; then shift; systemctl start "$@"; exit; fi

nl='
'
jobs='' notes='' units='' runners='' away='' gitlab=''

add_job() { case "$nl$jobs" in *"${nl}job $1$nl"*) ;; *) jobs="${jobs}job $1$nl" ;; esac; }

# containers first: the pass over /proc is quicker, so less time passes between it and the stop
for e in docker podman; do
  command -v "$e" >/dev/null 2>&1 || continue
  if ! names=$("$e" ps --format '{{.Names}}' 2>/dev/null); then away="$away $e"; continue; fi
  for n in $names; do
    # several containers belong to one job (build, helper, services): one line per job
    j=$(printf '%s\n' "$n" | sed -nE \
      -e 's/^(runner-.*-project-[0-9]+-concurrent-[0-9]+).*/GitLab \1/p' \
      -e 's/^((FORGEJO|GITEA)-ACTIONS-TASK-[0-9]+).*/\1/p')
    [ -n "$j" ] || continue
    case $j in
      GitLab*) url=$("$e" inspect -f '{{index .Config.Labels "com.gitlab.gitlab-runner.job.url"}}' "$n" 2>/dev/null)
               case $url in http*) j="$j ($url)" ;; esac ;;
    esac
    add_job "$j"
  done
done

name_of() { c=''; { read -r c < "$1/comm"; } 2>/dev/null; }
has_arg() { tr '\0' '\n' < "$1/cmdline" 2>/dev/null | grep -qxE -e "$2"; }

# the runner's systemd unit from its cgroup; none for one in a container (another PID namespace) or a user's unit
add_runner() {
  unit='' where='not a systemd service'
  if [ "$(readlink "$1/ns/pid" 2>/dev/null)" != "$(readlink "$root/proc/1/ns/pid" 2>/dev/null)" ]; then
    where='in a container'
  else
    while IFS= read -r l; do
      case ${l#*:*:} in
        */user.slice/*|/user.slice/*) where="a user's service" ;;
        *.service) unit=${l##*/} ;;
      esac
    done 2>/dev/null < "$1/cgroup"
  fi
  if [ -z "$unit" ]; then notes="${notes}note $c (pid ${1##*/}) is $where: not stopped, it can take a job until the reboot$nl"
  else
    case " $units " in *" $unit "*) ;; *) units="$units $unit" ;; esac
    case $c in gitlab-runner*) gitlab="$gitlab ${1##*/}:$unit" ;; esac
  fi
}

for p in "$root"/proc/[0-9]*; do
  name_of "$p"
  case $c in
    gitlab-runner*) has_arg "$p" 'run|run-single' || continue; runners="$runners ${p##*/}:GitLab" ;;
    forgejo-runner*) has_arg "$p" 'daemon|one-job' || continue; runners="$runners ${p##*/}:Forgejo" ;;
    act_runner*|gitea-runner*) has_arg "$p" daemon || continue; runners="$runners ${p##*/}:Gitea" ;;
    Runner.Listener) ;;
    Runner.Worker) add_job "GitHub Actions (Runner.Worker, pid ${p##*/})"; continue ;;
    *) continue ;;
  esac
  add_runner "$p"
done

# a GitLab runner that finished after an earlier `stop` asked it to: systemd starts it again after RestartSec
for u in $(systemctl list-units --type=service --state=auto-restart --plain --no-legend 2>/dev/null | cut -d' ' -f1); do
  systemctl show -p ExecStart "$u" 2>/dev/null | grep -qE '[/ ]gitlab-runner[^ ]* run( |$)' || continue
  case " $units " in *" $u "*) ;; *) units="$units $u" ;; esac
done

if [ -n "$runners" ]; then
  for p in "$root"/proc/[0-9]*; do
    l=''; { read -r l < "$p/stat"; } 2>/dev/null
    # shellcheck disable=SC2086  # state and parent PID, after "(name)", which may hold spaces
    set -- ${l##*) }
    case ${1:-Z} in Z|X) continue ;; esac
    for r in $runners; do
      [ "$2" = "${r%%:*}" ] || continue
      name_of "$p"
      # the runner's own helpers: autoscaler plugins and docker-machine run without a job too
      case $c in fleeting*|docker-machine*|docker-credentia*) continue ;; esac
      add_job "${r#*:} job on the host itself ($c, pid ${p##*/})"
    done
  done
fi

printf '%s' "$jobs"
for u in $units; do echo "runner $u"; done
printf '%s' "$notes"
[ -z "$away" ] || [ -z "$units$notes" ] || echo "note$away did not answer: job containers were not checked"
[ "$mode" = stop ] && [ -z "$jobs" ] || exit 0

enabled() { [ "$(systemctl is-enabled "$1" 2>/dev/null)" = enabled ]; }
# the unit's runner process is still there (not a zombie)
running() {
  for g in $gitlab; do
    [ "${g#*:}" = "$1" ] || continue
    l=''; { read -r l < "$root/proc/${g%%:*}/stat"; } 2>/dev/null
    case ${l##*) } in ''|Z*|X*) ;; *) return 0 ;; esac
  done
  return 1
}

# Ask the GitLab runners to finish. Only with Restart=always (what GitLab's package sets up): there systemd brings the
# runner back by itself when the reboot is called off while it still works; any other is just stopped below. A second
# SIGQUIT changes nothing.
asked=''
for u in $units; do
  running "$u" && enabled "$u" && [ "$(systemctl show -p Restart "$u" 2>/dev/null)" = Restart=always ] || continue
  systemctl kill -s QUIT --kill-who=main "$u" >/dev/null 2>&1 && asked="$asked $u"
done
i=0 left=$asked
while [ -n "$left" ]; do
  busy=''
  for u in $left; do if running "$u"; then busy="$busy $u"; fi; done
  left=$busy
  [ -n "$left" ] && [ "$i" -lt "${HM_CI_DRAIN:-10}" ] || break
  i=$((i + 1)); sleep 1
done
for u in $left; do echo "job GitLab runner still finishing its work ($u)"; done
[ -z "$left" ] || exit 0   # nothing is stopped before all have finished: only the last answer counts

for u in $units; do
  if ! enabled "$u"; then
    echo "note $u is not enabled, so the boot would not start it: not stopped, it can take a job until the reboot"
  elif systemctl stop "$u" >/dev/null 2>&1; then echo "stopped $u"
  else echo "note $u could not be stopped: it can take a job until the reboot"; fi
done
exit 0
