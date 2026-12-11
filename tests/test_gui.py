"""Tests for the Qt window, drawn offscreen with a fake root helper (no pkexec).
Skipped when python3-pyside6 is missing."""
import json
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtCore import QObject, Signal
    from PySide6.QtWidgets import QApplication
    from btsync import gui
except ImportError:
    gui = None

ROOT = Path(__file__).resolve().parent.parent
PHONES, MOUSE = "5C:80:B6:8E:78:ED", "E5:C6:A1:B2:C3:D4"
STATUS = {"time": 1765400000, "warnings": [], "devices": [
    {"adapter": "00:11:22:33:44:55", "device": PHONES, "name": "Phones",
     "state": "conflict", "newer": "windows"},
    {"adapter": "00:11:22:33:44:55", "device": MOUSE, "name": "Mouse",
     "state": "to_windows", "newer": None},
]}

if gui:
    class FakeHelper(QObject):
        output = Signal(str)
        sent = []

        def __init__(self, write, parent=None):
            super().__init__(parent)
            self.write, self.started = write, False

        def running(self):
            return self.started

        def send(self, request, callback):
            self.started = True
            FakeHelper.sent.append((self.write, request))
            callback({"code": 0, "output": "ok"})

        def stop(self):
            self.started = False


@unittest.skipUnless(gui, "python3-pyside6 is not installed")
class WindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        (ROOT / ".tmp").mkdir(exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT / ".tmp")
        root = Path(self.tmp.name)
        self.saved = gui.STATE_DIR, gui.CONF, gui.AUTOSTART, gui.Helper
        gui.STATE_DIR, gui.CONF = root, root / "bt-sync.conf"
        gui.AUTOSTART = root / "autostart" / "bt-sync-gui.desktop"
        gui.Helper = FakeHelper
        FakeHelper.sent = []
        gui.CONF.write_text("WINDOWS_PARTITION=UUID=F00D\n")
        (root / "status.json").write_text(json.dumps(STATUS))
        self.window = gui.Window()

    def tearDown(self):
        gui.STATE_DIR, gui.CONF, gui.AUTOSTART, gui.Helper = self.saved
        self.window.deleteLater()
        self.tmp.cleanup()

    def test_rows_choices_and_plan(self):
        t = self.window.table
        self.assertEqual(t.rowCount(), 2)
        self.assertEqual(t.item(0, 2).text(), "Different keys")
        box = t.cellWidget(0, 3)
        self.assertEqual([box.itemText(i) for i in range(box.count())],
                         ["Keep Windows (newer)", "Keep Fedora", "Decide later"])
        self.assertEqual(box.currentText(), "Keep Windows (newer)")
        self.assertIsNone(t.cellWidget(1, 3))
        self.assertEqual(self.window.plan.text(), "Sync will copy 1 changed device(s) and settle 1 conflict(s).")

    def test_reload_uses_read_only_helper(self):
        self.window.reload()
        self.assertEqual(FakeHelper.sent, [(False, {"cmd": "status"})])

    def test_sync_sends_choices_then_reads_through_writer(self):
        self.window.table.cellWidget(0, 3).setCurrentIndex(1)  # Keep Fedora
        self.window.sync()
        self.window.reload()
        self.assertEqual(FakeHelper.sent, [
            (True, {"cmd": "sync", "resolutions": {PHONES: "linux"}}),
            (True, {"cmd": "status"}),  # the writer is running now, so no second helper
        ])

    def test_decide_later_sends_no_resolution(self):
        self.window.table.cellWidget(0, 3).setCurrentIndex(2)
        self.assertEqual(self.window.plan.text(), "Sync will copy 1 changed device(s).")
        self.window.sync()
        self.assertEqual(FakeHelper.sent, [(True, {"cmd": "sync", "resolutions": {}})])

    def test_partition_choice_saves_then_reloads(self):
        self.window.partitions.clear()
        self.window.partitions.addItem("/dev/x", "UUID=BEEF")
        self.window.choose_partition()
        self.assertEqual(FakeHelper.sent, [(True, {"cmd": "configure", "partition": "UUID=BEEF"}),
                                           (True, {"cmd": "status"})])

    def test_no_partition_asks_for_one_and_does_not_read(self):
        gui.CONF.unlink()
        self.window.show_status(STATUS)
        self.assertIn("pick the partition", self.window.summary.text())
        self.window.reload()
        self.assertEqual(FakeHelper.sent, [])

    def test_autostart_toggle(self):
        self.window.toggle_autostart(True)
        self.assertIn("Exec=bt-sync-gui --tray", gui.AUTOSTART.read_text())
        self.window.toggle_autostart(False)
        self.assertFalse(gui.AUTOSTART.exists())


@unittest.skipUnless(gui, "python3-pyside6 is not installed")
class HelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_real_process_round_trip(self):
        """The real Helper and QProcess, against a stand-in for 'bt-sync serve'."""
        import sys
        from PySide6.QtCore import QEventLoop, QTimer
        (ROOT / ".tmp").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            serve = Path(tmp) / "serve.py"
            serve.write_text(
                "import json, sys\n"
                "assert sys.argv[1:] == ['serve', '--write'], sys.argv\n"
                "for line in sys.stdin:\n"
                "    r = json.loads(line)\n"
                "    print(json.dumps({'id': r['id'], 'code': 0, 'output': 'did ' + r['cmd']}), flush=True)\n")
            saved = gui.Helper.launcher, gui.cli
            gui.Helper.launcher, gui.cli = [], lambda: [sys.executable, str(serve)]
            try:
                helper, answers, loop = gui.Helper(write=True), [], QEventLoop()
                for cmd in ("status", "sync"):
                    helper.send({"cmd": cmd}, lambda a: (answers.append(a["output"]),
                                                         len(answers) == 2 and loop.quit()))
                QTimer.singleShot(5000, loop.quit)
                loop.exec()
                self.assertEqual(answers, ["did status", "did sync"])
                helper.stop()
                self.assertFalse(helper.running())
            finally:
                gui.Helper.launcher, gui.cli = saved

    def test_cancelled_password_answers_every_pending_request(self):
        helper, answers = gui.Helper(write=False), []
        helper.pending = {1: answers.append, 2: answers.append}
        helper.ended(126, None)
        self.assertEqual(len(answers), 2)
        self.assertIn("Not authorised", answers[0]["output"])
        self.assertFalse(helper.running())


if __name__ == "__main__":
    unittest.main()
