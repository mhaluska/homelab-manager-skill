"""CI jobs before a reboot (GitHub issue #367): tasks/ci-jobs.sh against a fake /proc, Docker and systemctl, and
tasks/ci-jobs.yml as patch-linux.yml and patch-proxmox-node.yml use it, run by ansible-playbook on this machine."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import SCRIPTS  # noqa: E402

PLAYBOOKS = SCRIPTS.parent / "assets/repo-template/ansible/playbooks"
SCRIPT = PLAYBOOKS / "tasks/ci-jobs.sh"

# both read the fake host's directory from HM_CI_ROOT, as ci-jobs.sh does
DOCKER = textwrap.dedent("""\
    #!/bin/sh
    [ -e "$HM_CI_ROOT/docker-down" ] && exit 1
    case "$1" in
      ps) # one job fewer on each look: `containers` holds one line per look
          [ -e "$HM_CI_ROOT/containers" ] || exit 0
          head -1 "$HM_CI_ROOT/containers" | tr ' ' '\\n'
          if [ "$(wc -l < "$HM_CI_ROOT/containers")" -gt 1 ]; then
            sed 1d "$HM_CI_ROOT/containers" > "$HM_CI_ROOT/c.new"; mv "$HM_CI_ROOT/c.new" "$HM_CI_ROOT/containers"
          fi ;;
      inspect) case "$4" in *-build) echo https://git.example/g/p/-/jobs/7 ;; *) echo '<no value>' ;; esac ;;
    esac
    """)
SYSTEMCTL = textwrap.dedent("""\
    #!/bin/sh
    case "$1" in
      is-enabled) [ -e "$HM_CI_ROOT/disabled" ] && { echo disabled; exit 1; }; echo enabled ;;
      *) echo "$*" >> "$HM_CI_ROOT/systemctl.log" ;;
    esac
    """)
GITLAB = ("gitlab-runner", ["/usr/bin/gitlab-runner", "run", "--config", "/etc/gitlab-runner/config.toml"])
UNIT = "0::/system.slice/gitlab-runner.service\n"
JOB = "runner-abc123-project-12-concurrent-0-0f0f0f-build"
JOB_LINE = "GitLab runner-abc123-project-12-concurrent-0"


class Hosts:
    """Fake hosts below one directory, and the fake commands."""

    def __init__(self, test):
        self.top = Path(tempfile.mkdtemp())
        test.addCleanup(shutil.rmtree, self.top)
        (self.top / "bin").mkdir()
        for name, text in (("docker", DOCKER), ("systemctl", SYSTEMCTL), ("podman", "#!/bin/sh\nexit 0\n")):
            (self.top / "bin" / name).write_text(text)
            (self.top / "bin" / name).chmod(0o755)
        self.env = dict(os.environ, PATH=f"{self.top / 'bin'}:{os.environ['PATH']}", ANSIBLE_NOCOLOR="1",
                        ANSIBLE_LOCALHOST_WARNING="false", ANSIBLE_INVENTORY_UNPARSED_WARNING="false")

    def host(self, name="h", *procs, containers=None):
        """procs: (pid, ppid, comm, argv, cgroup[, state[, pid namespace]])"""
        root = self.top / name
        self.proc(root, 1, 0, "systemd", ["/sbin/init"], "0::/init.scope\n")
        for p in procs:
            self.proc(root, *p)
        if containers is not None:
            (root / "containers").write_text("".join(line + "\n" for line in containers))
        return root

    @staticmethod
    def proc(root, pid, ppid, comm, argv, cgroup, state="S", ns="host"):
        d = root / "proc" / str(pid)
        (d / "ns").mkdir(parents=True)
        (d / "comm").write_text(comm[:15] + "\n")
        (d / "cmdline").write_text("\0".join(argv) + "\0")
        (d / "cgroup").write_text(cgroup)
        (d / "stat").write_text(f"{pid} ({comm[:15]}) {state} {ppid} 1 1 0 -1\n")
        (d / "ns/pid").symlink_to(f"pid:[{ns}]")

    def script(self, root, *args):
        r = subprocess.run(["sh", str(SCRIPT), *args], env={**self.env, "HM_CI_ROOT": str(root)}, capture_output=True,
                           text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        return r.stdout.splitlines()

    def log(self, name="h"):
        f = self.top / name / "systemctl.log"
        return f.read_text().splitlines() if f.exists() else []


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.h = Hosts(self)

    def test_no_runner(self):
        root = self.h.host("h", (50, 1, "bash", ["-bash"], "0::/user.slice/x\n"), containers=["web runner-ui db"])
        self.assertEqual(self.h.script(root, "check"), [])
        self.assertEqual(self.h.script(root, "stop"), [])
        (root / "docker-down").touch()                         # Docker without a runner: nothing to say
        self.assertEqual(self.h.script(root, "stop"), [])
        self.assertEqual(self.h.log(), [])

    def test_gitlab_docker_executor(self):
        root = self.h.host("h", (10, 1, *GITLAB, UNIT),
                           containers=[f"web {JOB} {JOB.replace('build', 'postgres-0')} runner-x-project-3-concurrent-1-9-helper"])
        self.assertEqual(self.h.script(root, "check"), [
            f"job {JOB_LINE} (https://git.example/g/p/-/jobs/7)", f"job {JOB_LINE}",
            "job GitLab runner-x-project-3-concurrent-1", "runner gitlab-runner.service"])
        self.assertNotIn("stopped", "".join(self.h.script(root, "stop")))   # a job runs: nothing is stopped
        self.assertEqual(self.h.log(), [])

    def test_gitlab_shell_executor(self):
        busy = self.h.host("busy", (10, 1, *GITLAB, UNIT), (20, 10, "su", ["su", "-s", "/bin/bash", "gitlab-runner"], UNIT),
                           (21, 20, "bash", ["bash", "-l"], UNIT),
                           (22, 21, "gitlab-runner", ["gitlab-runner", "artifacts-downloader"], UNIT))
        self.assertEqual(self.h.script(busy, "stop"),
                         ["job GitLab job on the host itself (su, pid 20)", "runner gitlab-runner.service"])
        # idle: the runner's own helpers, a zombie and other processes don't count
        idle = self.h.host("idle", (10, 1, *GITLAB, UNIT), (11, 10, "fleeting-plugin-aws", ["x"], UNIT),
                           (12, 10, "docker-machine", ["x"], UNIT), (13, 10, "bash", [], UNIT, "Z"),
                           (14, 1, "my (odd) name", ["x"], UNIT))
        self.assertEqual(self.h.script(idle, "check"), ["runner gitlab-runner.service"])
        self.assertEqual(self.h.log("idle"), [])               # check is read-only
        self.assertEqual(self.h.script(idle, "stop"), ["runner gitlab-runner.service", "stopped gitlab-runner.service"])
        self.assertEqual(self.h.log("idle"), ["stop gitlab-runner.service"])
        self.assertEqual(self.h.script(idle, "start", "gitlab-runner.service"), [])
        self.assertEqual(self.h.log("idle")[-1], "start gitlab-runner.service")

    def test_github_actions(self):
        unit = "actions.runner.org-repo.host1.service"
        cg = f"12:cpu:/\n1:name=systemd:/system.slice/{unit}\n"      # cgroup v1
        listener = (31, 30, "Runner.Listener", ["/opt/r/bin/Runner.Listener", "run"], cg)
        self.assertEqual(self.h.script(self.h.host("idle", listener), "stop"), [f"runner {unit}", f"stopped {unit}"])
        busy = self.h.host("busy", listener, (32, 31, "Runner.Worker", ["/opt/r/bin/Runner.Worker", "spawnclient"], cg))
        self.assertEqual(self.h.script(busy, "stop"), ["job GitHub Actions (Runner.Worker, pid 32)", f"runner {unit}"])

    def test_forgejo_and_gitea(self):
        cg = "0::/system.slice/forgejo-runner.service\n"
        root = self.h.host("f", (10, 1, "forgejo-runner", ["forgejo-runner", "daemon"], cg),
                           containers=["FORGEJO-ACTIONS-TASK-41_WORKFLOW-aa_JOB-build GITEA-ACTIONS-TASK-7_x"])
        self.assertEqual(self.h.script(root, "check"),
                         ["job FORGEJO-ACTIONS-TASK-41", "job GITEA-ACTIONS-TASK-7", "runner forgejo-runner.service"])
        root = self.h.host("g", (10, 1, "act_runner", ["act_runner", "daemon"], cg), (11, 10, "bash", ["bash"], cg),
                           (12, 1, "act_runner", ["act_runner", "register"], cg))
        self.assertEqual(self.h.script(root, "check")[0], "job Gitea job on the host itself (bash, pid 11)")

    def test_what_is_not_stopped_is_said(self):
        root = self.h.host("c", (10, 1, *GITLAB, "0::/system.slice/docker-0f.scope\n", "S", "container"))
        out = self.h.script(root, "stop")
        self.assertEqual(out, ["note gitlab-runner (pid 10) is in a container: not stopped, it can take a job until the reboot"])
        root = self.h.host("d", (10, 1, *GITLAB, UNIT))
        (root / "disabled").touch()
        (root / "docker-down").touch()
        out = self.h.script(root, "stop")
        self.assertIn("note docker did not answer: job containers were not checked", out)
        self.assertIn("note gitlab-runner.service is not enabled", out[-1])
        self.assertEqual(self.h.log("c") + self.h.log("d"), [])


class PlaybookCase(unittest.TestCase):
    def setUp(self):
        self.h = Hosts(self)
        self.d = self.h.top / "playbooks"
        for f in ("tasks/ci-jobs.yml", "tasks/ci-jobs.sh"):
            (self.d / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(PLAYBOOKS / f, self.d / f)

    @staticmethod
    def plays(name):
        return json.loads(subprocess.run(["yq", "-o=json", "explode(.)", str(PLAYBOOKS / name)], capture_output=True,
                                         text=True, check=True).stdout)

    def run_play(self, play, inventory, *extra):
        # each task runs against the fake host it is delegated to
        play = {"gather_facts": False, "any_errors_fatal": True, **play, "environment": {
            "HM_CI_ROOT": str(self.h.top) + "/{{ (item.key if item is mapping else item)"
                                            " if item is defined else inventory_hostname }}"}}
        (self.d / "t.yml").write_text(json.dumps([play]))
        (self.d / "hosts.yml").write_text(json.dumps(inventory))
        r = subprocess.run(["ansible-playbook", "-i", "hosts.yml", "t.yml", "-e", "ci_jobs_poll=1", *extra], cwd=self.d,
                           env=self.h.env, capture_output=True, text=True, timeout=300)
        return r.returncode, " ".join((r.stdout + r.stderr).split())


@unittest.skipUnless(shutil.which("ansible-playbook") and shutil.which("yq"), "needs ansible-playbook and yq")
class PatchLinuxTests(PlaybookCase):
    def linux(self, *extra, hosts=("a", "b"), **hostvars):
        """patch-linux.yml from the CI check to the reboot, which only leaves a file."""
        tasks = self.plays("patch-linux.yml")[-1]["tasks"]
        names = [t.get("name", "") for t in tasks]
        first = next(i for i, n in enumerate(names) if n.startswith("Wait for running CI jobs"))
        last = next(i for i, n in enumerate(names) if n.startswith("Reboot (reboot=always"))
        part = tasks[first:last + 1]
        part[-1]["block"][0] = {"name": "Reboot", "ansible.builtin.shell": "{{ fake_reboot | default('true') }} && "
                                f"touch {self.h.top}/{{{{ inventory_hostname }}}}/rebooted", "register": "rebooted"}
        for h in hosts:
            (self.h.top / h / "rebooted").unlink(missing_ok=True)
        code, out = self.run_play(
            {"hosts": "all", "vars": {"hm_reboot_why": ["reboot=always"]}, "tasks": part},
            {"all": {"hosts": {h: {"ansible_connection": "local", **hostvars.get(h, {})} for h in hosts}}}, *extra)
        return code, out, [h for h in hosts if (self.h.top / h / "rebooted").exists()]

    def test_linux_idle_and_wait_then_idle(self):
        self.h.host("a", (10, 1, *GITLAB, UNIT), containers=[JOB, JOB, "web"])   # the job ends after two looks
        self.h.host("b")
        code, out, rebooted = self.linux()
        self.assertEqual((code, rebooted), (0, ["a", "b"]), out[-3000:])
        self.assertIn(f"Waiting up to 30.0 minutes for a: {JOB_LINE}", out)
        self.assertIn("a: no job runs, stopped gitlab-runner.service until the boot", out)
        self.assertEqual((self.h.log("a"), self.h.log("b")), (["stop gitlab-runner.service"], []))

    def test_linux_timeout_ignore_and_check_mode(self):
        self.h.host("a", (10, 1, *GITLAB, UNIT), containers=[JOB])
        self.h.host("b", (10, 1, *GITLAB, UNIT))
        code, out, rebooted = self.linux("-e", "ci_jobs_timeout=2")
        self.assertNotEqual(code, 0)
        self.assertEqual(rebooted, [])
        self.assertIn(f"CI jobs still run after 2 seconds, so nothing was stopped or rebooted: a: {JOB_LINE}", out)
        self.assertIn("-e ci_jobs=ignore", out)
        # the idle runner of the other host in the batch runs again
        self.assertEqual((self.h.log("a"), self.h.log("b")),
                         ([], ["stop gitlab-runner.service", "start gitlab-runner.service"]))
        code, out, rebooted = self.linux("-e", "ci_jobs=ignore")
        self.assertEqual((code, rebooted), (0, ["a", "b"]), out[-3000:])
        self.assertEqual((self.h.log("a"), len(self.h.log("b"))), ([], 2))
        code, out, rebooted = self.linux("--check")
        self.assertEqual((code, rebooted), (0, []), out[-3000:])
        self.assertNotIn(JOB_LINE, out)
        self.assertEqual((self.h.log("a"), len(self.h.log("b"))), ([], 2))
        code, out, rebooted = self.linux("-e", '{"hm_reboot_why": []}')      # no reboot: not even looked at
        self.assertEqual((code, rebooted), (0, []), out[-3000:])
        self.assertNotIn(JOB_LINE, out)

    def test_linux_failure_after_the_stop_starts_the_runners_again(self):
        for h in ("a", "b"):
            self.h.host(h, (10, 1, *GITLAB, UNIT))
        code, out, rebooted = self.linux(b={"pre_reboot_command": "echo no cluster >&2; exit 3"})
        self.assertNotEqual(code, 0)
        self.assertEqual(rebooted, [])
        self.assertIn("pre_reboot_command failed (rc 3), so the host was not rebooted: no cluster", out)
        both = ["stop gitlab-runner.service", "start gitlab-runner.service"]
        self.assertEqual((self.h.log("a"), self.h.log("b")), (both, both))
        code, out, rebooted = self.linux(a={"fake_reboot": "false"})            # the reboot command itself fails
        self.assertNotEqual(code, 0)
        self.assertEqual(self.h.log("a"), both * 2)

    def test_containers_of_a_finished_job_are_not_expected_back(self):  # GitHub issue #369
        play = self.plays("patch-linux.yml")[-1]
        before = next(t for t in play["pre_tasks"] if t["name"].startswith("Running containers before patching"))
        names = [t["name"] for t in play["post_tasks"]]
        after = play["post_tasks"][names.index("Containers that ran before run again"):
                                   names.index("Containers still down after restarting Docker") + 1]
        show = {"ansible.builtin.debug": {"msg": "DOWN={{ hm_down | join(',') }}."}}
        services = JOB.replace("build", "docker-0")
        running = f"web gitlab-runner {JOB} {services} FORGEJO-ACTIONS-TASK-41_WORKFLOW-aa GITEA-ACTIONS-TASK-7_x"
        self.h.host("job", containers=[running, "web gitlab-runner"])
        self.h.host("lost", containers=[running, "gitlab-runner"])      # an ordinary container is gone: still noticed
        code, out = self.run_play({"hosts": "all", "any_errors_fatal": False, "tasks": [before, *after, show]},
                                  {"all": {"hosts": {h: {"ansible_connection": "local"} for h in ("job", "lost")}}},
                                  "-e", "container_retries=0")
        self.assertEqual(code, 0, out[-3000:])
        self.assertIn("DOWN=.", out)
        self.assertIn("DOWN=docker web.", out)
        self.assertEqual((self.h.log("job"), self.h.log("lost")), ([], ["restart containerd", "restart docker"]))
        # the names are the ones the detection looks for
        script = SCRIPT.read_text()
        for pattern in ("runner-.*-project-[0-9]+-concurrent-[0-9]+", "(FORGEJO|GITEA)-ACTIONS-TASK-[0-9]+"):
            self.assertIn(pattern, script)
            self.assertIn(pattern, before["ansible.builtin.shell"])

    def test_linux_host_that_cannot_be_asked(self):
        self.h.host("a")
        self.h.host("b", (10, 1, *GITLAB, UNIT))
        code, out, rebooted = self.linux(a={"ansible_connection": "ssh", "ansible_host": "127.0.0.1", "ansible_port": 1})
        self.assertNotEqual(code, 0)
        self.assertEqual(rebooted, [])
        self.assertIn("Can't tell whether CI jobs run here (unreachable), so nothing was rebooted", out)
        self.assertEqual(self.h.log("b"), ["stop gitlab-runner.service", "start gitlab-runner.service"])


@unittest.skipUnless(shutil.which("ansible-playbook") and shutil.which("yq"), "needs ansible-playbook and yq")
class PatchProxmoxNodeTests(PlaybookCase):
    GUESTS = [  # vmid, name, type, action
        (101, "web", "vm", "stop"), (102, "router", "vm", "keep"), (103, "ct", "lxc", "migrate"),
        (104, "live", "vm", "migrate"), (105, "nohost", "vm", "stop"), (106, "win", "vm", "stop"),
        (107, "gone", "vm", "stop"), (108, "twin", "lxc", "ha")]

    def node(self, *extra, tasks=()):
        """patch-proxmox-node.yml's CI steps; the block that moves guests gets the given tasks instead of its own."""
        play = self.plays("patch-proxmox-node.yml")[0]
        wait = next(t for t in play["tasks"] if t.get("name", "").startswith("Wait for CI jobs running on the guests"))
        move = next(t for t in play["tasks"] if t.get("name", "").startswith("Move guests off"))
        ci = [t for t in move["block"] if "CI" in t["name"]]
        self.assertEqual([t["name"].split()[0] for t in ci], ["Stop", "Wait", "Every"])
        self.assertIs(move["block"][0], ci[0])
        move["block"] = [ci[0], *tasks, *ci[1:]]
        keep = ("hm_ci_guests", "hm_ci_not_linux", "by_action")
        local = {"ansible_connection": "local"}
        return self.run_play(
            {"hosts": "pve1", "tasks": [wait, {"name": "WINDOW", "ansible.builtin.debug": {"msg": "opened"}}, move],
             "vars": {**{k: play["vars"][k] for k in keep}, "hm_do_reboot": True, "migrate_back": True, "hm_site": "home",
                      "plan_site": "home", "plan": {"default_site": True, "guests": [
                          {"vmid": v, "name": n, "type": t, "action": a, "status": "running"} for v, n, t, a in self.GUESTS]}}},
            {"all": {"children": {
                "site_home": {"hosts": {"pve1": local, "web.example": local, "edge": {**local, "proxmox_vmid": 102}, "ct": local,
                                        "live": local, "gone": {"ansible_connection": "ssh", "ansible_host": "127.0.0.1",
                                                                      "ansible_port": 1}}},
                "site_other": {"hosts": {"twin": local}},             # the same name at another site
                "windows": {"hosts": {"win": {}}}}}}, *extra)

    def test_node_checks_the_guests_that_go_down(self):
        self.h.host("web.example", (10, 1, *GITLAB, UNIT), containers=[JOB, "x"])
        self.h.host("edge")
        self.h.host("ct", (10, 1, *GITLAB, UNIT), containers=["x"])
        self.h.host("live", (10, 1, *GITLAB, UNIT), containers=[JOB])
        self.h.host("twin", (10, 1, *GITLAB, UNIT), containers=[JOB])
        code, out = self.node()
        self.assertEqual(code, 0, out[-4000:])
        self.assertIn(f"minutes for web.example: {JOB_LINE}", out)
        for line in ("nohost (105): CI jobs not checked (not in the inventory)",
                     "win (106): CI jobs not checked (not a Linux host)",
                     "twin (108): CI jobs not checked (not in the inventory)",
                     "gone: CI jobs not checked (unreachable)"):
            self.assertIn(line, out)
        self.assertEqual(self.h.log("web.example"), ["stop gitlab-runner.service"])
        self.assertEqual(self.h.log("ct"), ["stop gitlab-runner.service"] * 2)   # again before it goes back
        self.assertEqual(self.h.log("live") + self.h.log("twin") + self.h.log("edge"), [])

    def test_node_timeout_and_failures(self):
        web = self.h.host("web.example", (10, 1, *GITLAB, UNIT), containers=[JOB])
        self.h.host("edge")
        self.h.host("ct", (10, 1, *GITLAB, UNIT))
        code, out = self.node("-e", "ci_jobs_timeout=1")
        self.assertNotEqual(code, 0)
        self.assertIn(f"nothing was stopped or rebooted: web.example: {JOB_LINE}", out)
        self.assertNotIn("WINDOW", out)                             # before the Zabbix window opens
        self.assertEqual(self.h.log("web.example") + self.h.log("ct"), [])
        code, out = self.node("--check")
        self.assertEqual(code, 0, out[-4000:])
        self.assertNotIn(JOB_LINE, out)
        self.assertEqual(self.h.log("web.example") + self.h.log("ct"), [])
        # a migration that fails: the runners of guests that never went down run again
        (web / "containers").unlink()
        code, out = self.node(tasks=[{"name": "Migrate", "ansible.builtin.command": "false"}])
        self.assertNotEqual(code, 0)
        both = ["stop gitlab-runner.service", "start gitlab-runner.service"]
        self.assertEqual((self.h.log("web.example"), self.h.log("ct")), (both, both))
        # a job on a container that goes back: waited for, then named, and the node's run goes on
        job = {"name": "Reboot", "ansible.builtin.copy": {"dest": str(self.h.top / "ct/containers"), "content": JOB + "\n"}}
        code, out = self.node("-e", "ci_jobs_timeout=1", tasks=[job])
        self.assertEqual(code, 0, out[-4000:])
        self.assertIn(f"ct: still running after the time limit, and lost now: {JOB_LINE}", out)


class WiringTests(unittest.TestCase):
    def test_order(self):
        linux = (PLAYBOOKS / "patch-linux.yml").read_text()
        self.assertLess(linux.index("tasks/ci-jobs.yml\n      vars:\n        ci_phase: stop"),
                        linux.index("- name: Pre-reboot command"))
        node = (PLAYBOOKS / "patch-proxmox-node.yml").read_text()
        order = [node.index(s) for s in ("- name: LVM-thin pools before the reboot", "- name: Wait for CI jobs running on",
                                         "- name: Zabbix maintenance window", "- name: The control path does not run",
                                         "- name: Stop the idle CI runners", "- name: HA node maintenance on",
                                         "- name: Wait for CI jobs on the containers", "- name: Migrate guests back")]
        self.assertEqual(order, sorted(order))
        for pb in (linux, node):
            self.assertIn("that: ci_jobs | default('wait') in ['wait', 'ignore']", pb)


if __name__ == "__main__":
    unittest.main()
