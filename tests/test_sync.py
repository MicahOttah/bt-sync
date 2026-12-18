"""Tests for bt-sync's sync, status and menu, against a fake BlueZ folder and an
in-memory stand-in for the Windows hive. Made-up keys; no root; nothing outside
the git-ignored .tmp/ folder is touched."""
import contextlib
import copy
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from btsync import core
from test_core import ADAPTER, CLASSIC, LE, LE_INFO, LINK, info, windows

ROOT = Path(__file__).resolve().parent.parent
NEW = bytes.fromhex("99" * 16)


class FakeHive:
    """Stands in for btsync.hive: keeps the Windows key model in memory."""
    HiveError = Exception

    def __init__(self):
        self.model = windows()
        self.problems = []
        self.writes = 0

    def read_model(self, path):
        return copy.deepcopy(self.model)

    def read_times(self, path):  # unknown times: no side is suggested as newer
        return {a: {"classic": None, "le": {d: None for d in e["le"]}} for a, e in self.model.items()}

    def write_problems(self, path):
        return list(self.problems)

    def backup(self, path, folder, stamp):
        return f"{folder}/fake-backup"

    def write(self, path, changes):
        self.writes += 1
        for adapter, sub, name, t, data in changes:
            value = data if t == core.REG_BINARY else int.from_bytes(data, "little")
            if sub:
                self.model[adapter]["le"][sub][name] = value
            else:
                self.model[adapter]["classic"][name] = value


class SyncTests(unittest.TestCase):
    def setUp(self):
        (ROOT / ".tmp").mkdir(exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT / ".tmp")
        self.root = Path(self.tmp.name)
        spec = importlib.util.spec_from_file_location("bt_sync_cli", ROOT / "bt-sync.py")
        self.cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.cli)
        self.hive = FakeHive()
        self.cli.hive = self.hive
        self.cli.BT_DIR = self.root / "bt"
        self.cli.STATE_DIR = self.root / "state"
        self.cli.CONF = self.root / "bt-sync.conf"
        self.cli.need_root = lambda: None
        self.cli.bluetooth_active = lambda: False
        self.cli.systemctl = lambda action: self.fail("bluetooth was not running")
        self.cli.backup_bluez = lambda: None
        self.cli.service_enabled = lambda: False
        self.cli.LOG_FILE = self.root / "bt-sync.log"
        (self.root / "SYSTEM").write_bytes(b"")
        self.adir = self.cli.BT_DIR / core.colon(ADAPTER)
        # Classic device: Fedora holds an older key. LE device: already the same.
        self.write_info(CLASSIC, "[General]\nName=Phones\n\n[LinkKey]\nKey=" + "00" * 16 + "\n")
        le = info(LE_INFO)
        core.apply_le(le, self.hive.model[ADAPTER]["le"][LE], True)
        self.write_info(LE, "".join(f"[{s}]\n" + "".join(f"{k}={v}\n" for k, v in le[s].items()) + "\n"
                                    for s in le.sections()))

    def tearDown(self):
        self.tmp.cleanup()

    def write_info(self, dev, text):
        d = self.adir / core.colon(dev)
        d.mkdir(parents=True, exist_ok=True)
        (d / "info").write_text(text)

    def read_info(self, dev):
        return info((self.adir / core.colon(dev) / "info").read_text())

    def run_cli(self, *argv, answers=()):
        old, sys.argv = sys.argv, ["bt-sync.py", *argv, "--hive", str(self.root / "SYSTEM")]
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out), \
                    mock.patch("builtins.input", side_effect=list(answers)), \
                    mock.patch("os.geteuid", return_value=0), \
                    mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.cli.main()
        finally:
            sys.argv = old
        return out.getvalue()

    def pending(self):
        return json.loads((self.cli.STATE_DIR / "pending.json").read_text())

    def test_first_run_records_conflict_and_changes_nothing(self):
        out = self.run_cli("sync")
        self.assertIn("CONFLICT", out)
        self.assertEqual(self.read_info(CLASSIC)["LinkKey"]["Key"], "00" * 16)
        self.assertEqual([p["device"] for p in self.pending()], [core.colon(CLASSIC)])
        state = (self.cli.STATE_DIR / "state.json").read_text()
        self.assertEqual(list(json.loads(state)[ADAPTER]), [LE])
        self.assertNotIn(LINK.hex(), state.lower())  # fingerprints only, never keys
        self.assertEqual(self.hive.writes, 0)

    def status(self):
        return json.loads((self.cli.STATE_DIR / "status.json").read_text())

    def test_status_only_writes_status_file(self):
        out = self.run_cli("status")
        self.assertIn("CONFLICT", out)
        self.assertEqual(sorted(p.name for p in self.cli.STATE_DIR.iterdir()), ["status.json"])
        self.assertEqual((self.cli.STATE_DIR / "status.json").stat().st_mode & 0o777, 0o644)
        self.assertNotIn(LINK.hex(), (self.cli.STATE_DIR / "status.json").read_text().lower())
        states = {d["device"]: d["state"] for d in self.status()["devices"]}
        self.assertEqual(states, {core.colon(CLASSIC): "conflict", core.colon(LE): "same"})

    def test_status_file_after_sync_and_partial_run(self):
        self.run_cli("sync")
        self.run_cli("sync", "--resolve", "windows", "--only", core.colon(CLASSIC))
        states = {d["device"]: d["state"] for d in self.status()["devices"]}
        self.assertEqual(states, {core.colon(CLASSIC): "same", core.colon(LE): "same"})
        self.hive.problems = ["Windows Fast Startup is on; turn it off in Windows first"]
        self.run_cli("status")
        self.assertEqual(self.status()["warnings"], self.hive.problems)

    def test_runs_are_logged_without_keys(self):
        self.run_cli("sync", "--resolve", "windows")
        log = self.cli.LOG_FILE.read_text()
        self.assertIn("sync --resolve windows", log)
        self.assertIn("LinkKey updated", log)
        self.assertNotIn(LINK.hex(), log.lower())
        self.assertEqual(self.cli.LOG_FILE.stat().st_mode & 0o777, 0o644)

    def test_log_is_trimmed(self):
        self.cli.LOG_LIMIT = 1000
        self.cli.LOG_FILE.write_text("x" * 5000)
        self.cli.append_log("t", "new run")
        self.assertLess(self.cli.LOG_FILE.stat().st_size, 1000)
        self.assertTrue(self.cli.LOG_FILE.read_text().rstrip().endswith("new run"))

    def serve(self, write, *requests):
        args = self.cli.namespace(hive=str(self.root / "SYSTEM"), write=write)
        answers = io.StringIO()
        self.cli.serve(args, requests=[json.dumps(r) + "\n" for r in requests], answers=answers)
        return [json.loads(line) for line in answers.getvalue().splitlines()]

    def test_serve_read_only(self):
        status, sync = self.serve(False, {"id": 1, "cmd": "status"}, {"id": 2, "cmd": "sync"})
        self.assertEqual((status["id"], status["code"]), (1, 0))
        self.assertIn("Phones", status["output"])
        self.assertNotEqual(sync["code"], 0)
        self.assertIn("read-only", sync["output"])
        self.assertEqual(self.read_info(CLASSIC)["LinkKey"]["Key"], "00" * 16)

    def test_serve_write_with_resolutions(self):
        [answer] = self.serve(True, {"id": 7, "cmd": "sync",
                                     "resolutions": {core.colon(CLASSIC): "windows"}})
        self.assertEqual(answer["code"], 0)
        self.assertEqual(self.read_info(CLASSIC)["LinkKey"]["Key"], LINK.hex().upper())
        self.assertIn("gui: sync", self.cli.LOG_FILE.read_text())

    def test_serve_survives_bad_requests(self):
        answers = self.serve(True, {"id": 1, "cmd": "nope"}, {"id": 2, "cmd": "status"})
        self.assertEqual([a["code"] != 0 for a in answers], [True, False])

    def test_entries_without_keys_are_not_listed(self):
        self.write_info("aabbccddee01", "[General]\nName=Old phone\nTrusted=true\n")
        out = self.run_cli("status")
        self.assertNotIn("Old phone", out)
        self.assertNotIn("AA:BB:CC:DD:EE:01", [d["device"] for d in self.status()["devices"]])

    def test_configure_saves_partition(self):
        self.run_cli("configure", "--partition", "UUID=F00D")
        self.assertIn("WINDOWS_PARTITION=UUID=F00D", self.cli.CONF.read_text())

    def test_resolve_windows_then_in_sync(self):
        self.run_cli("sync")
        self.run_cli("sync", "--resolve", "windows")
        self.assertEqual(self.read_info(CLASSIC)["LinkKey"]["Key"], LINK.hex().upper())
        self.assertEqual(self.pending(), [])
        self.assertNotIn("CONFLICT", self.run_cli("sync"))

    def test_resolve_linux_writes_windows(self):
        self.run_cli("sync", "--resolve", "linux")
        self.assertEqual(self.hive.model[ADAPTER]["classic"][CLASSIC], b"\x00" * 16)
        self.assertNotIn("CONFLICT", self.run_cli("sync"))

    def test_windows_change_goes_to_fedora(self):
        self.run_cli("sync", "--resolve", "windows")
        self.hive.model[ADAPTER]["le"][LE]["LTK"] = NEW
        self.assertIn("Windows -> Fedora", self.run_cli("sync"))
        self.assertEqual(self.read_info(LE)["LongTermKey"]["Key"], NEW.hex().upper())

    def test_fedora_change_goes_to_windows(self):
        self.run_cli("sync", "--resolve", "windows")
        self.write_info(CLASSIC, "[General]\nName=Phones\n\n[LinkKey]\nKey=" + NEW.hex().upper() + "\n")
        self.assertIn("Fedora -> Windows", self.run_cli("sync"))
        self.assertEqual(self.hive.model[ADAPTER]["classic"][CLASSIC], NEW)
        self.assertNotIn("Fedora -> Windows", self.run_cli("sync"))

    def test_fast_startup_blocks_windows_writes(self):
        self.run_cli("sync", "--resolve", "windows")
        self.write_info(CLASSIC, "[General]\nName=Phones\n\n[LinkKey]\nKey=" + NEW.hex().upper() + "\n")
        self.hive.problems = ["Windows Fast Startup is on; turn it off in Windows first"]
        out = self.run_cli("sync")
        self.assertIn("Fast Startup", out)
        self.assertIn("wait for the next sync", out)
        self.assertEqual(self.hive.writes, 0)
        self.hive.problems = []
        self.assertIn("Fedora -> Windows", self.run_cli("sync"))

    def test_moved_le_device_is_renamed(self):
        (self.adir / core.colon(LE)).rename(self.adir / "E5:C6:A1:B2:C3:99")
        self.assertIn("new address", self.run_cli("sync"))
        self.assertTrue((self.adir / core.colon(LE) / "info").exists())

    def test_missing_linux_section_is_a_conflict_not_same(self):
        # Windows has a link key too, Linux only the LE keys: not in sync.
        self.hive.model[ADAPTER]["classic"][LE] = NEW
        out = self.run_cli("status")
        self.assertIn("CONFLICT", out)
        self.run_cli("sync", "--resolve", "windows")
        self.assertEqual(self.read_info(LE)["LinkKey"]["Key"], NEW.hex().upper())

    def test_device_matched_by_id_takes_windows_address_and_keys(self):
        # Windows knows the LE device under another address, but both sides store
        # the same Bluetooth Device ID (PnP ID): it is the same device.
        new = "e5c6a1b2c300"
        le = self.hive.model[ADAPTER]["le"]
        le[new] = dict(le.pop(LE), LTK=NEW)
        self.hive.model[ADAPTER]["ids"] = {new: (2, 13652, 62981, 2048)}
        path = self.adir / core.colon(LE) / "info"
        self.write_info(LE, path.read_text()
                        + "[DeviceID]\nSource=2\nVendor=13652\nProduct=62981\nVersion=2048\n")
        out = self.run_cli("sync")
        self.assertIn("new address", out)
        self.assertFalse((self.adir / core.colon(LE)).exists())
        self.assertEqual(self.read_info(new)["LongTermKey"]["Key"], NEW.hex().upper())
        self.assertEqual(self.read_info(new)["General"]["Name"], "Mouse")

    def test_two_alike_devices_are_not_matched_by_id(self):
        # Same Device ID and name on two Linux devices: too ambiguous to move.
        new = "e5c6a1b2c300"
        le = self.hive.model[ADAPTER]["le"]
        le[new] = dict(le.pop(LE))
        self.hive.model[ADAPTER]["ids"] = {new: (2, 13652, 62981, 2048)}
        block = "[DeviceID]\nSource=2\nVendor=13652\nProduct=62981\nVersion=2048\n"
        self.write_info(LE, (self.adir / core.colon(LE) / "info").read_text() + block)
        self.write_info("e5c6a1b2c399", "[General]\nName=Mouse\n\n[LongTermKey]\nKey=" + "A" * 32
                        + "\n\n" + block)
        out = self.run_cli("status")
        self.assertIn("only paired in Windows", out)
        self.assertIn("only paired in Fedora", out)
        self.assertTrue((self.adir / core.colon(LE) / "info").exists())
        self.assertFalse((self.adir / core.colon(new)).exists())

    def test_dry_run_writes_nothing(self):
        out = self.run_cli("sync", "--resolve", "windows", "--dry-run")
        self.assertIn("Dry run", out)
        self.assertEqual(self.read_info(CLASSIC)["LinkKey"]["Key"], "00" * 16)
        self.assertFalse(self.cli.STATE_DIR.exists())

    def test_menu_sync_asks_about_the_conflict(self):
        out = self.run_cli(answers=["2", "w", "q"])
        self.assertIn("Phones 5C:80:B6:8E:78:ED has different keys", out)
        self.assertEqual(self.read_info(CLASSIC)["LinkKey"]["Key"], LINK.hex().upper())

    def test_menu_skip_keeps_conflict(self):
        self.run_cli(answers=["2", "", "q"])  # newer side unknown, so Enter means skip
        self.assertEqual(len(self.pending()), 1)


if __name__ == "__main__":
    unittest.main()
