import gc
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path

from gitprotector import fullscan, progress, remediate, scanner

from . import samples


class Recorder(progress.Tracker):
    """Also checks, at every report, that the bar never goes back or past the end."""

    def __init__(self, steps):
        super().__init__("test", steps)
        self.order, self.shares = [], [0.0]

    def step(self, key, *args, **kw):
        super().step(key, *args, **kw)
        if not self.order or self.order[-1] != key:
            self.order.append(key)
        self.shares.append(self.fraction())


class TrackerTest(unittest.TestCase):
    STEPS = [("a", "First", 1), ("b", "Second", 3)]

    def test_share_and_states(self):
        t = progress.Tracker("x", self.STEPS)
        self.assertEqual(0, t.fraction())
        t.step("a", 5)  # total unknown: no made-up share
        self.assertEqual(0, t.fraction())
        t.step("b", 1, 2)
        self.assertAlmostEqual(.25 + .75 / 2, t.fraction())
        self.assertEqual(["done", "running"], [t.step_state(0), t.step_state(1)])
        t.finish("error")
        self.assertEqual(["done", "error"], [t.step_state(0), t.step_state(1)])

    def test_several_items(self):
        t = progress.Tracker("x", self.STEPS)
        t.item(1, 4, "second of four")
        self.assertAlmostEqual(.25, t.fraction())
        t.step("b", 3, 3)
        self.assertAlmostEqual(.5, t.fraction())
        t.item(2, 4, "third")
        self.assertEqual("waiting", t.step_state(1))
        self.assertAlmostEqual(.5, t.fraction())

    def test_parts_at_the_same_time(self):
        t = progress.Tracker("Scan", self.STEPS, "repositories")
        one, two = t.part("one", 4), t.part("two", 4)
        with one:
            one.step("a")
            two.step("b", 1, 3)
            self.assertEqual("one, two", t.detail)
            self.assertEqual({"a": (1, 4), "b": (0, 4)}, t.counts)
            self.assertAlmostEqual(.5 / 4, t.fraction())
        self.assertEqual("Scan: 1 of 4 repositories done", t.heading())
        self.assertEqual({"a": (2, 4), "b": (1, 4)}, t.counts)
        self.assertAlmostEqual(1.5 / 4, t.fraction())
        self.assertEqual(["running", "running"], [t.step_state(0), t.step_state(1)])
        with self.assertRaises(KeyError), two:
            raise KeyError  # stopped: not finished, and the bar does not go back
        self.assertEqual(1, t.parts_done)
        self.assertAlmostEqual(1.5 / 4, t.fraction())
        for _ in range(3):
            with t.part("x", 4) as part:
                part.step("a")
        self.assertEqual(["done", "done"], [t.step_state(0), t.step_state(1)])
        t.item(0, 2, "next")
        self.assertEqual((0, "Scan: 1 of 2 repositories, next"), (t.part_total, t.heading()))

    def test_parts_are_ignored_when_nobody_watches(self):
        with progress.QUIET.part("x", 2) as part:
            part.step("a", 1, 2)

    def test_skipped_step_is_not_shown_as_done(self):
        t = progress.Tracker("x", self.STEPS)
        t.step("a", 1, 1)
        t.finish()
        self.assertEqual(["done", "waiting"], [t.step_state(0), t.step_state(1)])
        self.assertEqual(1, t.fraction())


class ScansReport(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gp-prog-"))
        os.environ["GITPROTECTOR_HOME"] = str(self.tmp / "home")
        self.root = self.tmp / "site"
        for rel, text in {"package.json": samples.PKG_SIDE_FILE, "init": samples.INIT_JS, "a/app.py": samples.CLEAN_PY}.items():
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")

    def tearDown(self):
        os.environ.pop("GITPROTECTOR_HOME", None)
        shutil.rmtree(self.tmp, onerror=lambda f, p, _e: (os.chmod(p, 0o700), f(p)))  # quarantine is read-only

    def check(self, job, order):
        self.assertEqual(order, job.order)
        self.assertEqual(sorted(job.shares), job.shares)
        self.assertLessEqual(job.shares[-1], 1)

    def test_folder(self):
        job = Recorder(scanner.FOLDER_STEPS)
        report = scanner.scan_worktree(self.root, progress=job)
        self.check(job, ["find", "files"])
        self.assertEqual((3, 3), job.counts["files"])
        self.assertEqual(len(report.findings), job.findings)
        plain = scanner.scan_worktree(self.root)
        self.assertEqual([f.to_dict() for f in plain.findings], [f.to_dict() for f in report.findings])

    def test_full_scan_and_clean_up(self):
        job = Recorder(fullscan.STEPS)
        res = fullscan.run(roots=[str(self.root)], progress=job)
        self.check(job, ["settings", "startup", "find", "files"])
        self.assertEqual((3, 3), job.counts["files"])
        mine = [f for f in res.findings if str(self.tmp) in str(Path(f.path)) and not f.location]
        clean = Recorder(remediate.STEPS)
        fullscan.act_on(mine, "auto", clean)
        self.check(clean, ["clean", "imports"])
        self.assertEqual((0, 1), (clean.index, clean.total))

    def test_stop_while_counting_reads_nothing(self):
        cancel = threading.Event()

        class Stop(Recorder):
            def step(self, key, *a, **k):
                super().step(key, *a, **k)
                if key == "find":
                    cancel.set()
        res = fullscan.run(roots=[str(self.root)], progress=Stop(fullscan.STEPS), cancel=cancel)
        self.assertTrue(res.cancelled)
        self.assertEqual(0, res.files)


class PanelTest(unittest.TestCase):
    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"no display: {exc}")
        self.addCleanup(self._free)
        from gitprotector import ui
        self.ui = ui
        ui.setup(self.root)
        self.root.geometry("900x400")

    def _free(self):
        self.root.destroy()
        self.root = None
        gc.collect()  # here: Tk aborts the program if a thread of a later test does it

    def test_newest_unfinished_job_is_shown_and_result_stays(self):
        badges = []
        panel = self.ui.StepPanel(self.root, badges.append)
        panel.pack(fill="x")
        one, two = (progress.Tracker(n, TrackerTest.STEPS) for n in ("one", "two"))
        panel.start(one)
        panel.start(two)
        two.step("b", 1, 2, "x" * 500)
        self.root.update()
        time.sleep(.12)
        self.root.update()
        self.assertEqual("two", str(panel.head.cget("text")))
        self.assertAlmostEqual(625, float(panel.bar.cget("value")), delta=1)
        panel.finish(two, "two is finished")
        time.sleep(.12)
        self.root.update()
        self.assertEqual("one", str(panel.head.cget("text")))
        panel.finish(one, "one is finished")
        self.root.update()
        self.assertEqual("one is finished", str(panel.head.cget("text")))
        self.assertEqual("", badges[-1])

    def test_select_all(self):
        table = self.ui.Table(self.root, (("a", 90, "A"),))
        table.box.pack()
        button = table.all_button(self.root)
        self.root.update()
        self.assertEqual("disabled", str(button.cget("state")))
        rows = [table.insert("", "end", values=(i,)) for i in range(3)]
        self.root.update()
        self.assertEqual("Select all (3)", button.cget("text"))
        button.invoke()
        self.root.update()
        self.assertEqual(tuple(rows), table.selection())
        self.assertEqual("Select none (3)", button.cget("text"))
        button.invoke()
        self.assertEqual((), table.selection())

    def test_large_cards_draw_fast(self):
        """Regression: a tiny middle in the stretched pictures made one card take many seconds."""
        self.ui.card(self.root).pack(fill="both", expand=True)
        start = time.time()
        self.root.update()
        self.assertLess(time.time() - start, 2)


if __name__ == "__main__":
    unittest.main()
