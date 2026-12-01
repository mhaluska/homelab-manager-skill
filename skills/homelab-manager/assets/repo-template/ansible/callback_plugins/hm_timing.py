"""Per-host timing summary at the end of a run (homelab-manager, GitHub issue #220).

Times every task on every host and, for each play that took at least MIN_PLAY_SECONDS, prints one line per host:
its batch, start and end, how long it was busy with its own tasks, how long it sat idle (waiting for the other
hosts of its batch, plus Ansible's own overhead between tasks), and its slowest steps. In a lockstep (linear)
batch every host waits for the slowest one, so a host with a long step next to hosts with a long idle time is
what paces the run. Enabled in ansible.cfg (callbacks_enabled = hm_timing); it only adds the summary.
"""
from __future__ import annotations

import time

from ansible.plugins.callback import CallbackBase

DOCUMENTATION = """
name: hm_timing
type: aggregate
short_description: per-host timing summary at the end of a run (homelab-manager)
description:
  - For each play that took at least a minute, one line per host with its batch, start, end, busy and idle time
    and its slowest steps.
requirements:
  - enable in ansible.cfg (callbacks_enabled)
"""

MIN_PLAY_SECONDS = 60   # shorter plays print nothing
SLOWEST_STEPS = 3       # steps listed per host
MIN_STEP_SECONDS = 5    # shorter steps are not listed


def fmt(seconds: float) -> str:
    """45s, 7m52s, 1h02m."""
    s = int(round(seconds))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m{s % 60:02d}s"
    return f"{s // 3600}h{s % 3600 // 60:02d}m"


def clock(t: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(t))


class Timings:
    """The bookkeeping, without Ansible: plays → batches → hosts → steps."""

    def __init__(self):
        self.plays = []      # [{'name', 'start', 'end', 'batches', 'hosts': {host: {...}}}]
        self.running = {}    # (host, task id) → start

    def play_start(self, name: str, now: float):
        # with serial, Ansible starts the same play again for every batch
        if self.plays and self.plays[-1]["name"] == name and not self.plays[-1].get("closed"):
            self.plays[-1]["batches"] += 1
        else:
            if self.plays:
                self.plays[-1]["closed"] = True
            self.plays.append({"name": name, "start": now, "end": now, "batches": 1, "hosts": {}})

    def task_start(self, host: str, task_id: str, now: float):
        self.running[(host, task_id)] = now

    def task_end(self, host: str, task_id: str, task_name: str, now: float):
        start = self.running.pop((host, task_id), None)
        if start is None or not self.plays:
            return
        play = self.plays[-1]
        play["end"] = max(play["end"], now)
        h = play["hosts"].setdefault(host, {"batch": play["batches"], "first": start, "last": now,
                                            "busy": 0.0, "steps": {}})
        h["first"], h["last"] = min(h["first"], start), max(h["last"], now)
        h["busy"] += now - start
        h["steps"][task_name] = h["steps"].get(task_name, 0.0) + now - start

    def summary(self) -> list[str]:
        out = []
        for play in self.plays:
            took = play["end"] - play["start"]
            if took < MIN_PLAY_SECONDS or not play["hosts"]:
                continue
            batches = f", {play['batches']} batches" if play["batches"] > 1 else ""
            out.append(f"Timing: {play['name'] or 'play'} took {fmt(took)}{batches}")
            width = max(len(h) for h in play["hosts"])
            for host, h in sorted(play["hosts"].items(), key=lambda kv: (kv[1]["first"], kv[0])):
                span = h["last"] - h["first"]
                steps = sorted(((t, n) for n, t in h["steps"].items() if t >= MIN_STEP_SECONDS), reverse=True)
                slow = ", ".join(f"{n} {fmt(t)}" for t, n in steps[:SLOWEST_STEPS])
                batch = f"batch {h['batch']}  " if play["batches"] > 1 else ""
                out.append(f"  {host:<{width}}  {batch}{clock(h['first'])}-{clock(h['last'])} {fmt(span)}"
                           f" (busy {fmt(h['busy'])}, idle {fmt(max(span - h['busy'], 0))})"
                           + (f"  slowest: {slow}" if slow else ""))
        return out


def _host(result):
    return (getattr(result, "host", None) or result._host).get_name()


def _task(result):
    return getattr(result, "task", None) or result._task


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "aggregate"
    CALLBACK_NAME = "hm_timing"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self):
        super().__init__()
        self.timings = Timings()

    def v2_playbook_on_play_start(self, play):
        self.timings.play_start(play.get_name().strip(), time.time())

    def v2_runner_on_start(self, host, task):
        self.timings.task_start(host.get_name(), task._uuid, time.time())

    def _end(self, result, *args, **kwargs):
        task = _task(result)
        self.timings.task_end(_host(result), task._uuid, task.get_name().strip(), time.time())

    v2_runner_on_ok = v2_runner_on_failed = v2_runner_on_skipped = v2_runner_on_unreachable = _end

    def v2_playbook_on_stats(self, stats):
        lines = self.timings.summary()
        if lines:
            self._display.banner("TIMING (hm_timing)")
            for line in lines:
                self._display.display(line)
