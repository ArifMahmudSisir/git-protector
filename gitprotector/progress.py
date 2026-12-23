"""What a scan or clean-up is doing right now, step by step.

Work functions take a ``Progress`` and report to it; they never know who is watching. The base class
ignores everything, ``Tracker`` keeps the state for the window, ``Printer`` writes lines to a terminal.
"""

from __future__ import annotations

import sys
import threading
import time


class Progress:
    def item(self, index: int, total: int, name: str) -> None:
        """Work on one of several things (repository 3 of 40) begins; its steps start again."""

    def step(self, key: str, done: int = 0, total: int = 0, detail: str = "") -> None:
        """Step ``key`` is running. ``total`` 0 = not known yet."""

    def found(self, count: int) -> None:
        """Findings so far."""

    def part(self, name: str, total: int) -> "Progress":
        """Context manager: the progress of one of ``total`` things that are worked on at the same time."""
        return QUIET

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None


QUIET = Progress()


class _Part(Progress):
    """One of the things a Tracker follows side by side. Leaving it normally counts it as finished; leaving it
    through an exception (stopped) does not."""

    def __init__(self, tracker, name):
        self.tracker, self.name = tracker, name
        self.at, self.share = -1, 0.0  # running step, and how much of it is done

    def step(self, key, done=0, total=0, detail=""):
        with self.tracker.lock:
            self.at, self.share = self.tracker.keys.index(key), (min(done / total, 1.0) if total else 0.0)
            self.tracker._count_parts()

    def __exit__(self, kind, *_):
        with self.tracker.lock:
            self.tracker.open.remove(self)
            self.tracker.parts_done += kind is None
            self.tracker._count_parts()


class Tracker(Progress):
    """Written by the working thread, read by the window. ``steps``: (key, label, weight), in order."""

    def __init__(self, title: str, steps, unit: str = ""):
        self.title, self.unit = title, unit
        self.steps = list(steps)
        self.keys = [k for k, _, _ in self.steps]
        self.lock = threading.Lock()
        self.started = time.monotonic()
        self.ended = None
        self.state = "running"  # then done, stopped or error
        self.index = self.total = 0
        self.name = self.detail = ""
        self.at = -1  # position of the running step
        self.counts: dict = {}  # key -> (done, total)
        self.findings = None
        self.part_total = self.parts_done = 0  # things worked on at the same time
        self.open: list = []
        self._best = 0.0

    def item(self, index, total, name):
        with self.lock:
            self.index, self.total, self.name = index, total, name
            self.at, self.counts, self.detail = -1, {}, ""
            self.part_total = self.parts_done = 0

    def part(self, name, total):
        part = _Part(self, name)
        with self.lock:
            if not self.part_total:
                self.at, self.counts = -1, {}
            self.part_total = total
            self.open.append(part)
            self._count_parts()
        return part

    def _count_parts(self):
        for i, key in enumerate(self.keys):
            passed = self.parts_done + sum(p.at > i for p in self.open)
            if passed or any(p.at == i for p in self.open):
                self.counts[key] = (passed, self.part_total)
        self.detail = ", ".join(p.name for p in self.open)

    def heading(self) -> str:
        unit = f" {self.unit}" if self.unit else ""
        if self.part_total:
            return f"{self.title}: {self.parts_done:,} of {self.part_total:,}{unit} done"
        if self.total:
            return f"{self.title}: {self.index + 1:,} of {self.total:,}{unit}, {self.name}"
        return self.title

    def step(self, key, done=0, total=0, detail=""):
        with self.lock:
            self.at = self.keys.index(key)
            self.counts[key] = (min(done, total) if total else done, total)
            self.detail = detail

    def found(self, count):
        self.findings = count

    def finish(self, state="done"):
        with self.lock:
            if self.ended is None:
                self.state, self.ended = state, time.monotonic()

    @property
    def seconds(self) -> float:
        return (self.ended or time.monotonic()) - self.started

    def step_state(self, i: int) -> str:
        if self.part_total:
            with self.lock:
                passed = self.counts.get(self.keys[i], (0, 0))[0]
                if passed >= self.part_total:
                    return "done"
                if passed or any(p.at == i for p in self.open):
                    return self.state
                return "waiting"
        if self.state == "done":
            # A step that never ran (for example nothing to download) is not shown as done.
            return "done" if self.keys[i] in self.counts else "waiting"
        if i < self.at:
            return "done" if self.keys[i] in self.counts else "waiting"
        return ("running" if self.state == "running" else self.state) if i == self.at else "waiting"

    def fraction(self) -> float:
        """0..1 over everything. Never goes backwards."""
        with self.lock:
            if self.state == "done":
                return 1.0
            whole = sum(w for _, _, w in self.steps) or 1
            if self.part_total:
                shares = sum((sum(w for _, _, w in self.steps[:p.at]) + self.steps[p.at][2] * p.share) / whole
                             for p in self.open if p.at >= 0)
                self._best = max(self._best, min((self.parts_done + shares) / self.part_total, 1.0))
                return self._best
            part = sum(w for _, _, w in self.steps[:max(self.at, 0)])
            if self.at >= 0:
                done, total = self.counts.get(self.keys[self.at], (0, 0))
                part += self.steps[self.at][2] * (done / total if total else 0)
            here = part / whole
            if self.total:
                here = (self.index + here) / self.total
            self._best = max(self._best, min(here, 1.0))
            return self._best


class Printer(Progress):
    """One line per step or item, and a line now and then inside long steps."""

    def __init__(self, labels=None, every=2.0):
        self.labels, self.every = labels or {}, every
        self.key, self.last, self.count = None, 0.0, 0
        self.lock, self.parts = threading.Lock(), 0

    def _print(self, text):
        self.last = time.monotonic()
        print(text, file=sys.stderr, flush=True)

    def item(self, index, total, name):
        self.key = None
        self._print(f"[{index + 1}/{total}] {name}" + (f"  ({self.count} finding(s) so far)" if self.count else ""))

    def part(self, name, total):
        with self.lock:
            self.parts += 1
            self._print(f"[{self.parts}/{total}] {name}")
        return QUIET

    def step(self, key, done=0, total=0, detail=""):
        if key == self.key and time.monotonic() - self.last < self.every:
            return
        self.key = key
        size = f" {done:,} of {total:,}" if total else f" {done:,}" if done else ""
        self._print(f"  {self.labels.get(key, key)}{size}" + (f"  {detail[-70:]}" if detail else ""))

    def found(self, count):
        self.count = count


def labels(steps) -> dict:
    return {key: label for key, label, _ in steps}
