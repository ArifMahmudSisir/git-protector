"""Spread the reading and checking of files over the processor cores.

Checking text against the rules is pure Python, which runs on one core at a time inside a process. Large scans
therefore use worker processes. They start only when there is enough work to win back their start-up time.
"""

from __future__ import annotations

import os
import sys
import threading
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait

MIN_FILES = 2500  # below this one process is faster


def count() -> int:
    return max(1, min((os.cpu_count() or 2) - 1, 16))


def _start_worker():
    """Run below normal priority, so the computer stays usable during a scan. End when the app ends, even if
    it was killed: a worker would otherwise wait forever for more work."""
    import multiprocessing
    parent = multiprocessing.parent_process()
    if parent:
        threading.Thread(target=lambda: (parent.join(), os._exit(1)), daemon=True).start()
    try:
        if os.name == "nt":
            import ctypes
            kernel = ctypes.windll.kernel32
            kernel.GetCurrentProcess.restype = ctypes.c_void_p
            kernel.SetPriorityClass(ctypes.c_void_p(kernel.GetCurrentProcess()), 0x4000)
        else:
            os.nice(5)
    except (OSError, AttributeError):
        pass


class Pool:
    """Worker processes, started at the first use. Several threads may share one."""

    def __init__(self):
        self.lock, self.executor = threading.Lock(), None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.executor:
            self.executor.shutdown(wait=False, cancel_futures=True)

    def submit(self, fn, *args):
        with self.lock:
            if self.executor is None:
                import multiprocessing
                # "spawn": a copied process with a window and running threads can hang.
                self.executor = ProcessPoolExecutor(count(), multiprocessing.get_context("spawn"), _start_worker)
        return self.executor.submit(fn, *args)

    def run(self, fn, jobs, parallel=True, stop=lambda: False):
        """Yield (job, result, error) as each ``fn(*job)`` finishes, in any order. Only a few jobs per worker
        wait in line, so stopping is quick and memory stays small."""
        if not parallel or count() == 1:
            for job in jobs:
                if stop():
                    return
                try:
                    yield job, fn(*job), None
                except Exception as exc:
                    yield job, None, exc
            return
        jobs, running, more = iter(jobs), {}, True
        while (more or running) and not stop():
            while more and len(running) < count() * 3:
                job = next(jobs, None)
                if job is None:
                    more = False
                else:
                    running[self.submit(fn, *job)] = job
            done, _ = wait(running, timeout=0.2, return_when=FIRST_COMPLETED)
            for future in done:
                job = running.pop(future)
                error = future.exception()
                yield job, None if error else future.result(), error
        for future in running:
            future.cancel()


def allow_packaged() -> None:
    """Must run first in the packaged app: a worker is the same program, started again."""
    if getattr(sys, "frozen", False):
        import multiprocessing
        multiprocessing.freeze_support()
