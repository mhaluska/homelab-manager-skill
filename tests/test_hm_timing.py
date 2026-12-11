"""The repo template's hm_timing callback (GitHub issue #220): per-host timing summary."""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

PLUGIN = (Path(__file__).resolve().parents[1] / "skills/homelab-manager/assets/repo-template/ansible"
          / "callback_plugins/hm_timing.py")


def load():
    """Import the plugin; without ansible (CI runs the unit tests on plain python3) against a stub base class."""
    if importlib.util.find_spec("ansible") is None:
        for name in ("ansible", "ansible.plugins", "ansible.plugins.callback"):
            sys.modules.setdefault(name, types.ModuleType(name))
        sys.modules["ansible.plugins.callback"].CallbackBase = type("CallbackBase", (), {"__init__": lambda s: None})
    spec = importlib.util.spec_from_file_location("hm_timing", PLUGIN)
    mod = importlib.util.module_from_spec(spec)
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True   # no __pycache__ in the repo template
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = keep
    return mod


hm_timing = load()


def run(t, host, task, start, end, name=None):
    t.task_start(host, task, start)
    t.task_end(host, task, name or task, end)


class TimingTest(unittest.TestCase):
    def test_fmt(self):
        self.assertEqual([hm_timing.fmt(s) for s in (4.6, 59, 60, 472, 3600, 3725)],
                         ["5s", "59s", "1m00s", "7m52s", "1h00m", "1h02m"])

    def test_lockstep_batch_shows_busy_idle_and_slowest_steps(self):
        t = hm_timing.Timings()
        t.play_start("Patch Linux hosts", 0)
        # the RHEL host updates for 8 minutes, the Debian host waits for it
        run(t, "rhel1", "facts", 0, 5, "Gathering Facts")
        run(t, "deb1", "facts", 0, 4, "Gathering Facts")
        run(t, "rhel1", "upd_rh", 5, 485, "Update (RHEL family)")
        run(t, "deb1", "upd_rh", 5, 5, "Update (RHEL family)")       # skipped
        run(t, "rhel1", "upd_deb", 485, 485, "Update (Debian family)")
        run(t, "deb1", "upd_deb", 485, 545, "Update (Debian family)")
        run(t, "rhel1", "result", 545, 545, "Result")
        run(t, "deb1", "result", 545, 545, "Result")
        lines = t.summary()
        self.assertEqual(lines[0], "Timing: Patch Linux hosts took 9m05s")
        rhel = next(line for line in lines if "rhel1" in line)
        deb = next(line for line in lines if "deb1" in line)
        self.assertIn(f"rhel1  {hm_timing.clock(0)}-{hm_timing.clock(545)} 9m05s (busy 8m05s, idle 1m00s)", rhel)
        self.assertIn("slowest: Update (RHEL family) 8m00s, Gathering Facts 5s", rhel)
        self.assertIn("9m05s (busy 1m04s, idle 8m01s)", deb)
        self.assertIn("slowest: Update (Debian family) 1m00s", deb)
        self.assertNotIn("batch", rhel)

    def test_serial_batches_are_numbered(self):
        t = hm_timing.Timings()
        t.play_start("Order the hosts", 0)
        run(t, "a", "df", 0, 2)
        run(t, "b", "df", 0, 2)
        t.play_start("Patch Linux hosts", 2)
        run(t, "a", "upd", 2, 100)
        t.play_start("Patch Linux hosts", 100)      # the next batch: the same play again
        run(t, "b", "upd", 100, 150)
        lines = t.summary()
        # the ordering play took 2 s: no summary for it
        self.assertEqual(lines[0], "Timing: Patch Linux hosts took 2m28s, 2 batches")
        self.assertIn("a  batch 1", lines[1])
        self.assertIn("b  batch 2", lines[2])

    def test_short_play_and_unstarted_task_print_nothing(self):
        t = hm_timing.Timings()
        t.play_start("ping", 0)
        run(t, "a", "ping", 0, 3)
        t.task_end("a", "never-started", "x", 500)
        self.assertEqual(t.summary(), [])

    def test_hosts_never_started_after_a_failure(self):  # GitHub issue #342
        t = hm_timing.Timings()
        t.play_start("Order the hosts", 0)                  # no batches: no targets
        for h in ("a", "b", "c", "d"):
            run(t, h, "df", 0, 1)
        t.play_start("Patch Linux hosts", 1, ["c", "a", "b", "d"])
        run(t, "c", "upd", 1, 50)
        t.play_start("Patch Linux hosts", 50, ["c", "a", "b", "d"])
        run(t, "a", "upd", 50, 60)                          # fails here: b and d never start
        self.assertEqual(t.not_started(), ["b", "d"])
        self.assertEqual(hm_timing.not_started_line(["b", "d"]),
                         "The run stopped at the first failure; never started: b, d. Once it is fixed, run them "
                         "with --limit b,d")
        t2 = hm_timing.Timings()
        t2.play_start("Patch Linux hosts", 0, ["a", "b"])  # failed before any host ran a task of the play
        self.assertEqual(t2.not_started(), [])

    def test_batched_hosts_only_for_serial_plays(self):
        class Inv:
            def get_hosts(self, pattern, order=None, ignore_restrictions=False):
                assert ignore_restrictions and pattern == "hm_patch_order"
                return [types.SimpleNamespace(get_name=lambda n=n: n) for n in ("x", "y")]
        vm = types.SimpleNamespace(_inventory=Inv())
        play = types.SimpleNamespace(serial=[1], hosts="hm_patch_order", order=None, _variable_manager=vm)
        self.assertEqual(hm_timing._batched_hosts(play), ["x", "y"])
        play.serial = []
        self.assertIsNone(hm_timing._batched_hosts(play))
        self.assertIsNone(hm_timing._batched_hosts(types.SimpleNamespace(serial=[1])))   # never breaks the run

    def test_steps_of_the_same_name_add_up(self):
        t = hm_timing.Timings()
        t.play_start("p", 0)
        run(t, "a", "inc1", 0, 40, "Wait")
        run(t, "a", "inc2", 40, 80, "Wait")
        self.assertIn("slowest: Wait 1m20s", t.summary()[1])


if __name__ == "__main__":
    unittest.main()
