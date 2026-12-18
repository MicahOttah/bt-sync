"""Opt-in test of btsync.hive against a copy of a real Windows SYSTEM hive.

Skipped unless BTSYNC_TEST_HIVE names a hive file. The file is copied into the
git-ignored .tmp/ folder first; the original is only read. Keep hive copies out
of git: they hold real pairing keys.

    BTSYNC_TEST_HIVE=.tmp/hive/SYSTEM python3 -m unittest discover -s tests
"""
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from btsync import core

SOURCE = os.environ.get("BTSYNC_TEST_HIVE")
WORK = Path(__file__).resolve().parent.parent / ".tmp"

try:
    import hivex  # noqa: F401
    HAVE_HIVEX = True
except ImportError:
    HAVE_HIVEX = False


@unittest.skipUnless(SOURCE and HAVE_HIVEX, "set BTSYNC_TEST_HIVE and install python3-hivex")
class HiveTests(unittest.TestCase):
    def setUp(self):
        from btsync import hive
        self.hive = hive
        WORK.mkdir(exist_ok=True)
        self.dir = tempfile.TemporaryDirectory(dir=WORK)
        self.path = os.path.join(self.dir.name, "SYSTEM")
        shutil.copyfile(SOURCE, self.path)

    def tearDown(self):
        self.dir.cleanup()

    def test_write_changes_only_the_planned_values(self):
        before = self.hive.read_model(self.path)
        changes = []
        for adapter, entry in before.items():
            for dev in list(entry["classic"])[:1]:
                changes.append((adapter, None, dev, core.REG_BINARY, b"\x11" * 16))
            for dev, vals in list(entry["le"].items())[:1]:
                if "LTK" in vals:
                    changes += [(adapter, dev, "LTK", core.REG_BINARY, b"\x22" * 16),
                                (adapter, dev, "EDIV", core.REG_DWORD, (7).to_bytes(4, "little")),
                                (adapter, dev, "ERand", core.REG_QWORD, (9).to_bytes(8, "little"))]
        if not changes:
            self.skipTest("no Bluetooth keys in this hive")
        self.hive.write(self.path, changes)

        after = self.hive.read_model(self.path)
        expected = {a: {"classic": dict(e["classic"]),
                        "le": {d: dict(v) for d, v in e["le"].items()},
                        "names": dict(e["names"]), "ids": dict(e["ids"])}
                    for a, e in before.items()}
        for adapter, sub, name, t, data in changes:
            value = int.from_bytes(data, "little") if t != core.REG_BINARY else data
            if sub:
                expected[adapter]["le"][sub][name] = value
            else:
                expected[adapter]["classic"][name] = value
        self.assertEqual(after, expected)
        self.assertFalse(os.path.exists(self.path + ".bt-sync-new"))
        with open(self.path, "rb") as f:
            head = f.read(12)
        self.assertEqual(head[4:8], head[8:12], "hive left marked as having unsaved changes")
        self.assertEqual(self.hive.write_problems(self.path), [])

    def test_fast_startup_is_reported(self):
        import hivex
        h = hivex.Hivex(self.path, write=True)
        power = h.root()
        cs = f"ControlSet{self.hive._dword(h, h.node_get_child(h.root(), 'Select'), 'Current'):03d}"
        for part in (cs, "Control", "Session Manager", "Power"):
            power = h.node_get_child(power, part)
        h.node_set_value(power, {"key": "HiberbootEnabled", "t": core.REG_DWORD,
                                 "value": (1).to_bytes(4, "little")})
        h.commit(self.path)
        self.assertTrue(any("Fast Startup" in p for p in self.hive.write_problems(self.path)))

    def test_failed_write_leaves_hive_untouched(self):
        original = Path(self.path).read_bytes()
        with self.assertRaises(self.hive.HiveError):
            self.hive.write(self.path, [("000000000000", None, "x", core.REG_BINARY, b"\x00")])
        self.assertEqual(Path(self.path).read_bytes(), original)
        self.assertFalse(os.path.exists(self.path + ".bt-sync-new"))


if __name__ == "__main__":
    unittest.main()
