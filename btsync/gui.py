# SPDX-License-Identifier: GPL-3.0-or-later
"""Tray icon and window for bt-sync. Runs as the user. Root work goes to at most two
helper processes per session, each started once with pkexec: a read-only one at
launch, and a read-write one the first time something is changed. The device list
comes from the world-readable /var/lib/bt-sync/status.json. Needs python3-pyside6."""
import datetime
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, QFileSystemWatcher, Qt, QUrl, Signal
from PySide6.QtGui import QAction, QDesktopServices, QIcon
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QGroupBox,
                               QHBoxLayout, QHeaderView, QLabel, QMenu, QPlainTextEdit,
                               QPushButton, QSystemTrayIcon, QTableWidget, QTableWidgetItem,
                               QVBoxLayout, QWidget)

from . import core

STATE_DIR = Path("/var/lib/bt-sync")
CONF = Path("/etc/bt-sync.conf")
LOG_FILE = Path("/var/log/bt-sync.log")
SERVICE = "bt-sync.service"
APP_ID = "io.github.micahottah.bt-sync"
AUTOSTART = Path.home() / ".config" / "autostart" / "bt-sync-gui.desktop"
HINTS = {"only_linux": "Pair it in Windows too, then come back",
         "only_windows": "Pair it in Fedora too",
         "same": "Nothing", "to_linux": "Press Sync", "to_windows": "Press Sync", "moved": "Press Sync"}


def cli():
    """Command line that runs the bt-sync CLI: installed, or next to this package."""
    if shutil.which("bt-sync"):
        return [shutil.which("bt-sync")]
    return [sys.executable, str(Path(__file__).resolve().parent.parent / "bt-sync.py")]


def read_status():
    try:
        return json.loads((STATE_DIR / "status.json").read_text())
    except (OSError, ValueError):
        return None


def configured_partition():
    try:
        for line in CONF.read_text().splitlines():
            if line.strip().startswith("WINDOWS_PARTITION="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return None


def desktop_file_installed():
    dirs = os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share").split(":")
    dirs.append(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share")))
    return any((Path(d) / "applications" / f"{APP_ID}.desktop").exists() for d in dirs if d)


ICON_FILE = Path(__file__).with_name("bt-sync.svg")


def icon(*names):
    for name in names:
        if QIcon.hasThemeIcon(name):
            return QIcon.fromTheme(name)
    return QIcon()


def app_icon():
    """bt-sync's own icon: a solid square, so it does not look like the
    desktop's Bluetooth settings icon."""
    return QIcon(str(ICON_FILE)) if ICON_FILE.exists() else icon("preferences-system-bluetooth", "bluetooth")


class Helper(QObject):
    """One root 'bt-sync serve' process, started with pkexec on first use and kept
    running, so the password is asked once. Answers arrive through the callbacks."""
    output = Signal(str)
    launcher = ["pkexec"]

    def __init__(self, write, parent=None):
        super().__init__(parent)
        self.write = write
        self.proc = None
        self.pending = {}
        self.buffer = b""
        self.last_id = 0

    def running(self):
        return self.proc is not None and self.proc.state() != QProcess.NotRunning

    def send(self, request, callback):
        if not self.running():
            self.proc = QProcess(self)
            self.proc.readyReadStandardOutput.connect(self.read_answers)
            self.proc.readyReadStandardError.connect(
                lambda: self.output.emit(bytes(self.proc.readAllStandardError()).decode(errors="replace").rstrip()))
            self.proc.finished.connect(self.ended)
            command = [*self.launcher, *cli(), "serve"] + (["--write"] if self.write else [])
            self.proc.start(command[0], command[1:])
        self.last_id += 1
        self.pending[self.last_id] = callback
        self.proc.write((json.dumps({**request, "id": self.last_id}) + "\n").encode())

    def read_answers(self):
        self.buffer += bytes(self.proc.readAllStandardOutput())
        while b"\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\n", 1)
            try:
                answer = json.loads(line)
            except ValueError:
                continue
            callback = self.pending.pop(answer.get("id"), None)
            if callback:
                callback(answer)

    def ended(self, code, _status):
        reason = "Not authorised: nothing was done." if code in (126, 127) \
            else f"The helper stopped (exit code {code})."
        pending, self.pending, self.proc = self.pending, {}, None
        for callback in pending.values():
            callback({"code": code or 1, "output": reason})

    def stop(self):
        """Closing its input ends the helper. It runs as root, so it can't be killed from here."""
        if self.running():
            self.proc.closeWriteChannel()
            self.proc.waitForFinished(3000)


class Window(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("bt-sync")
        self.setWindowIcon(app_icon())
        self.resize(820, 720)
        self.reader = Helper(write=False, parent=self)
        self.writer = Helper(write=True, parent=self)
        for helper in (self.reader, self.writer):
            helper.output.connect(self.log_text)
        self.busy = 0
        self.choices = {}
        self.hinted_tray = False

        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.checked = QLabel()

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Device", "Name", "State", "What to do"])
        self.table.verticalHeader().hide()
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionMode(QAbstractItemView.NoSelection)
        self.table.setFocusPolicy(Qt.NoFocus)
        self.table.setMinimumHeight(220)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.Stretch)

        self.plan = QLabel()
        self.reload_button = QPushButton(icon("view-refresh"), "Reload")
        self.reload_button.setToolTip("Read both sides again. Changes nothing.")
        self.reload_button.clicked.connect(self.reload)
        self.sync_button = QPushButton(icon("emblem-synchronizing", "view-refresh"), "Sync")
        self.sync_button.setToolTip("Copy whichever side changed, and apply your choices for conflicts.")
        self.sync_button.clicked.connect(self.sync)

        self.partitions = QComboBox()
        self.partitions.setToolTip("The partition Windows is installed on")
        self.save_partition = QPushButton("Use this partition")
        self.save_partition.clicked.connect(self.choose_partition)

        self.auto = QCheckBox("Sync automatically at boot and shutdown")
        self.auto.clicked.connect(self.toggle_service)
        self.login = QCheckBox("Start in the tray at login")
        self.login.setChecked(AUTOSTART.exists())
        self.login.clicked.connect(self.toggle_autostart)

        self.details = QPushButton("Show details")
        self.details.setCheckable(True)
        self.details.toggled.connect(self.show_details)
        open_log = QPushButton(icon("text-x-generic"), "Open log file")
        open_log.setToolTip(str(LOG_FILE))
        open_log.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(LOG_FILE))))
        quit_button = QPushButton(icon("application-exit"), "Quit")
        quit_button.clicked.connect(QApplication.quit)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(2000)
        self.log.hide()

        # Top to bottom in the order you use it: where Windows is, what's paired
        # where, apply, then make it automatic.
        step1 = QGroupBox("1. Where is Windows?")
        row = QHBoxLayout(step1)
        row.addWidget(self.partitions, 1)
        row.addWidget(self.save_partition)

        step2 = QGroupBox("2. Your devices")
        box = QVBoxLayout(step2)
        howto = QLabel("New device? Pair it in Fedora, then in Windows, then sync here and keep Windows.")
        howto.setWordWrap(True)
        box.addWidget(howto)
        box.addWidget(self.summary)
        box.addWidget(self.table)
        row = QHBoxLayout()
        row.addWidget(self.checked)
        row.addStretch()
        row.addWidget(self.reload_button)
        box.addLayout(row)

        step3 = QGroupBox("3. Sync")
        row = QHBoxLayout(step3)
        row.addWidget(self.plan, 1)
        row.addWidget(self.sync_button)

        step4 = QGroupBox("4. Keep it automatic")
        box = QVBoxLayout(step4)
        box.addWidget(self.auto)
        box.addWidget(self.login)

        bottom = QHBoxLayout()
        bottom.addWidget(self.details)
        bottom.addWidget(open_log)
        bottom.addStretch()
        bottom.addWidget(quit_button)
        layout = QVBoxLayout(self)
        layout.addWidget(step1)
        layout.addWidget(step2, 3)
        layout.addWidget(step3)
        layout.addWidget(step4)
        layout.addLayout(bottom)
        layout.addWidget(self.log, 1)

        self.load_partitions()
        self.load_service()
        self.show_status(read_status())

    # -------------------------------------------------------------- display
    def show_status(self, status):
        level, text = core.status_summary(status)
        if not configured_partition():
            level, text = "attention", "Start with step 1: pick the partition Windows is on."
        self.summary.setText(text)
        self.summary.setStyleSheet("font-weight: bold" if level == "attention" else "")
        when = status and status.get("time")
        self.checked.setText(f"Read {datetime.datetime.fromtimestamp(when):%Y-%m-%d %H:%M}" if when else "")
        devices = (status or {}).get("devices", [])
        self.choices = {}
        self.table.setRowCount(len(devices))
        for row, d in enumerate(devices):
            state = "Different keys" if d["state"] == "conflict" else core.STATE_LABELS.get(d["state"], d["state"])
            hint = HINTS.get(d["state"], "")
            for col, value in enumerate([d["device"], d["name"] or "(no name)", state, hint]):
                self.table.setItem(row, col, QTableWidgetItem(value))
            self.table.setCellWidget(row, 3, self.choice_box(d) if d["state"] == "conflict" else None)
        self.table.resizeRowsToContents()
        self.show_plan()

    def choice_box(self, d):
        box = QComboBox()
        newer = d.get("newer")
        for side, label in (("windows", "Keep Windows"), ("linux", "Keep Fedora")):
            box.addItem(label + (" (newer)" if side == newer else ""), side)
        box.addItem("Decide later", None)
        box.setCurrentIndex({"windows": 0, "linux": 1}.get(newer, 2))
        box.setToolTip("Keep the side you paired the device with last: the device only "
                       "remembers that one. The other side gets a copy when you press Sync.")
        self.choices[d["device"]] = box
        box.currentIndexChanged.connect(self.show_plan)
        return box

    def resolutions(self):
        return {dev: box.currentData() for dev, box in self.choices.items() if box.currentData()}

    def show_plan(self):
        status = read_status() or {}
        waiting = sum(d["state"] in ("to_linux", "to_windows", "moved") for d in status.get("devices", []))
        settle = len(self.resolutions())
        parts = ([f"copy {waiting} changed device(s)"] if waiting else []) + \
                ([f"settle {settle} conflict(s)"] if settle else [])
        self.plan.setText(("Sync will " + " and ".join(parts) + ".") if parts else "Nothing to sync.")

    def log_text(self, text):
        if text:
            self.log.appendPlainText(text)

    def show_details(self, on):
        self.log.setVisible(on)
        self.details.setText("Hide details" if on else "Show details")

    def load_partitions(self):
        out = subprocess.run(["lsblk", "-J", "-o", "PATH,UUID,FSTYPE,LABEL,SIZE,MOUNTPOINTS"],
                             capture_output=True, text=True).stdout
        current = configured_partition()
        self.partitions.clear()
        for p in core.ntfs_partitions(json.loads(out or "{}")):
            has_windows = any((Path(m) / "Windows/System32/config/SYSTEM").exists() for m in p["mounts"])
            text = f"{p['path']}  {p['size']}  {p['label']}".strip()
            self.partitions.addItem(text + ("  (Windows found)" if has_windows else ""), p["source"])
            if p["source"] == current or (not current and has_windows):
                self.partitions.setCurrentIndex(self.partitions.count() - 1)
        if not self.partitions.count():
            self.partitions.addItem("No NTFS partition found", None)

    def load_service(self):
        state = subprocess.run(["systemctl", "is-enabled", SERVICE],
                               capture_output=True, text=True).stdout.strip()
        self.auto.setChecked(state == "enabled")
        self.auto.setEnabled(state in ("enabled", "disabled"))
        self.auto.setText("Sync automatically at boot and shutdown"
                          + ("" if self.auto.isEnabled() else " (needs the RPM installed)"))

    def set_busy(self, change):
        self.busy += change
        for w in (self.reload_button, self.sync_button, self.save_partition, self.auto, self.table):
            w.setEnabled(not self.busy)
        if self.busy:
            self.plan.setText("Working...")
        else:
            self.load_service()
            self.show_plan()

    # -------------------------------------------------------------- actions
    def request(self, request, write, then=None):
        """Send a request to the helper; the read-write one also serves reads once started."""
        helper = self.writer if write or self.writer.running() else self.reader
        self.log.appendPlainText(f"\n> {request['cmd']}")
        self.set_busy(+1)

        def answered(answer):
            output = answer.get("output", "").strip()
            self.log_text(output)
            if answer.get("code"):
                lines = output.splitlines()
                self.summary.setText(lines[-1] if lines else "Something went wrong.")
                self.summary.setStyleSheet("font-weight: bold")
            self.set_busy(-1)
            if then and not answer.get("code"):
                then()
            elif not answer.get("code"):
                self.show_status(read_status())
        helper.send(request, answered)

    def reload(self):
        if configured_partition():
            self.request({"cmd": "status"}, write=False)

    def sync(self):
        self.request({"cmd": "sync", "resolutions": self.resolutions()}, write=True)

    def choose_partition(self):
        source = self.partitions.currentData()
        if source:
            self.request({"cmd": "configure", "partition": source}, write=True, then=self.reload)

    def toggle_service(self, on):
        self.request({"cmd": "service", "on": on}, write=True, then=self.load_service)

    def toggle_autostart(self, on):
        if on:
            AUTOSTART.parent.mkdir(parents=True, exist_ok=True)
            AUTOSTART.write_text("[Desktop Entry]\nType=Application\nName=bt-sync\n"
                                 "Exec=bt-sync-gui --tray\nIcon=bt-sync\n"
                                 "X-GNOME-Autostart-enabled=true\n")
        elif AUTOSTART.exists():
            AUTOSTART.unlink()

    def stop_helpers(self):
        for helper in (self.reader, self.writer):
            helper.stop()

    def closeEvent(self, event):
        tray = getattr(self, "tray", None)
        if tray and tray.isVisible():
            event.ignore()
            self.hide()
            if not self.hinted_tray:
                tray.showMessage("bt-sync", "Still running in the tray. Right-click the icon and "
                                 "choose Quit to stop it.", QSystemTrayIcon.Information)
                self.hinted_tray = True
        else:
            event.accept()
            QApplication.quit()


class Tray(QSystemTrayIcon):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.level = None
        self.menu = QMenu()  # kept on self: a menu without an owner gets garbage collected
        self.menu.addAction(QAction("Open bt-sync", self.menu, triggered=self.show_window))
        self.menu.addAction(QAction("Sync", self.menu, triggered=window.sync))
        self.menu.addSeparator()
        self.menu.addAction(QAction("Quit", self.menu, triggered=QApplication.quit))
        self.setContextMenu(self.menu)
        self.activated.connect(self.clicked)

    def show_status(self, status):
        level, text = core.status_summary(status)
        self.setIcon(icon("dialog-warning") if level == "attention" else app_icon())
        self.setToolTip(f"bt-sync\n{text}")
        if level == "attention" and self.level != "attention":
            self.showMessage("bt-sync", text, QSystemTrayIcon.Warning)
        self.level = level

    def clicked(self, reason):
        if reason == QSystemTrayIcon.Trigger:
            if self.window.isVisible():
                self.window.hide()
            else:
                self.show_window()

    def show_window(self):
        self.window.show()
        self.window.raise_()
        self.window.activateWindow()


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("bt-sync")
    if desktop_file_installed():  # otherwise the desktop portal logs a warning about it
        app.setDesktopFileName(APP_ID)
    window = Window()
    tray = Tray(window) if QSystemTrayIcon.isSystemTrayAvailable() else None
    window.tray = tray
    app.setQuitOnLastWindowClosed(tray is None)
    app.aboutToQuit.connect(window.stop_helpers)

    def refresh():
        status = read_status()
        if not window.busy:
            window.show_status(status)
        if tray:
            tray.show_status(status)
        if not watcher.files() and (STATE_DIR / "status.json").exists():
            watcher.addPath(str(STATE_DIR / "status.json"))

    # Watch the folder too: each write replaces the file, which drops a file watch.
    watcher = QFileSystemWatcher([str(p) for p in (STATE_DIR, STATE_DIR / "status.json") if p.exists()])
    watcher.directoryChanged.connect(lambda _: refresh())
    watcher.fileChanged.connect(lambda _: refresh())
    if tray:
        tray.show_status(read_status())
        tray.show()
    if "--tray" not in sys.argv or not tray:
        window.show()
        window.reload()  # the one read-only password prompt
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
