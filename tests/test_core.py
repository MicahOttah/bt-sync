"""Tests for btsync.core. All keys here are made up.

Run from the repository root:  python3 -m unittest discover -s tests
"""
import configparser
import copy
import unittest

from btsync import core

ADAPTER = "001a7dda7113"
CLASSIC = "5c80b68e78ed"
LE = "e5c6a1b2c3d4"
LINK = bytes.fromhex("00112233445566778899aabbccddeeff")
LTK = bytes.fromhex("0f0e0d0c0b0a09080706050403020100")
IRK = bytes.fromhex("102030405060708090a0b0c0d0e0f000")
EDIV = 0x1234
ERAND = 0x0102030405060708

# Windows key model, as btsync.hive.read_model returns it.
WINDOWS = {ADAPTER: {
    "classic": {CLASSIC: LINK},
    "le": {LE: {"LTK": LTK, "KeyLength": 16, "ERand": ERAND, "EDIV": EDIV, "IRK": IRK,
                "Address": 0xe5c6a1b2c3d4, "AuthReq": 0x2d}},
}}


def windows():
    return copy.deepcopy(WINDOWS)


def info(text):
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str
    cp.read_string(text)
    return cp


LE_INFO = """
[General]
Name=Mouse

[LongTermKey]
Key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
Authenticated=0
EncSize=16
EDiv=1
Rand=2

[IdentityResolvingKey]
Key=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
"""


class MacTests(unittest.TestCase):
    def test_colon_and_flat(self):
        self.assertEqual(core.colon("5c80b68e78ed"), "5C:80:B6:8E:78:ED")
        self.assertEqual(core.colon("5C-80-B6-8E-78-ED"), "5C:80:B6:8E:78:ED")
        self.assertEqual(core.flat("5C:80:B6:8E:78:ED"), "5c80b68e78ed")


class InfoEditTests(unittest.TestCase):
    def test_apply_classic(self):
        self.assertEqual(core.apply_classic(info("[General]\nName=x\n"), LINK), "missing")
        cp = info("[LinkKey]\nKey=00\nType=4\n")
        self.assertEqual(core.apply_classic(cp, LINK), "updated")
        self.assertEqual(cp["LinkKey"]["Key"], LINK.hex().upper())
        self.assertEqual(cp["LinkKey"]["Type"], "4")
        self.assertEqual(core.apply_classic(cp, LINK), "same")

    def test_apply_le(self):
        cp = info(LE_INFO)
        self.assertEqual(core.apply_le(cp, WINDOWS[ADAPTER]["le"][LE], True), ("LongTermKey", True))
        s = cp["LongTermKey"]
        self.assertEqual(s["Key"], LTK.hex().upper())
        self.assertEqual(s["EncSize"], "16")
        self.assertEqual(s["EDiv"], str(EDIV))
        self.assertEqual(s["Rand"], str(ERAND))
        self.assertEqual(s["Authenticated"], "0")
        self.assertEqual(cp["IdentityResolvingKey"]["Key"], IRK[::-1].hex().upper())
        self.assertEqual(core.apply_le(cp, WINDOWS[ADAPTER]["le"][LE], True), ("LongTermKey", False))

    def test_apply_le_irk_as_is_and_zero_keylength(self):
        vals = dict(WINDOWS[ADAPTER]["le"][LE], KeyLength=0)
        cp = info(LE_INFO)
        core.apply_le(cp, vals, reverse_irk=False)
        self.assertEqual(cp["LongTermKey"]["EncSize"], "16")  # left alone when 0
        self.assertEqual(cp["IdentityResolvingKey"]["Key"], IRK.hex().upper())

    def test_apply_le_peripheral_section_and_none(self):
        cp = info("[PeripheralLongTermKey]\nKey=00\n")
        self.assertEqual(core.apply_le(cp, {"LTK": LTK}, True), ("PeripheralLongTermKey", True))
        self.assertEqual(core.apply_le(info("[General]\n"), {"LTK": LTK}, True), (None, False))

    def test_apply_classic_create(self):
        cp = info("[General]\nName=x\n")
        self.assertEqual(core.apply_classic(cp, LINK, create=True), "updated")
        self.assertEqual(cp["LinkKey"]["Key"], LINK.hex().upper())
        self.assertEqual(cp["LinkKey"]["Type"], "4")

    def test_apply_le_create_sections(self):
        vals = {"LTK": LTK, "KeyLength": 16, "IRK": IRK, "CSRK": b"\x55" * 16}
        cp = info("[General]\nName=x\n")
        self.assertEqual(core.apply_le(cp, vals, True, create=True), ("LongTermKey", True))
        self.assertEqual(cp["LongTermKey"]["Key"], LTK.hex().upper())
        self.assertEqual(cp["PeripheralLongTermKey"]["Key"], LTK.hex().upper())
        self.assertEqual(cp["IdentityResolvingKey"]["Key"], IRK[::-1].hex().upper())
        legacy = info("[General]\nName=x\n")
        self.assertEqual(core.apply_le(legacy, {"LTK": LTK}, True, create=True),
                         ("PeripheralLongTermKey", True))
        self.assertEqual(legacy["SlaveLongTermKey"]["Key"], LTK.hex().upper())

    def test_apply_le_updates_both_roles_when_secure_connections(self):
        vals = dict(WINDOWS[ADAPTER]["le"][LE], CSRK=b"\x55" * 16)
        cp = info("[LongTermKey]\nKey=00\n[PeripheralLongTermKey]\nKey=00\n[SlaveLongTermKey]\nKey=00\n")
        core.apply_le(cp, vals, True)
        self.assertEqual(cp["LongTermKey"]["Key"], LTK.hex().upper())
        self.assertEqual(cp["PeripheralLongTermKey"]["Key"], LTK.hex().upper())
        self.assertEqual(cp["SlaveLongTermKey"]["Key"], "00")  # old name, not read
        cp = info("[LongTermKey]\nKey=00\n[SlaveLongTermKey]\nKey=00\n")
        core.apply_le(cp, vals, True)
        self.assertEqual(cp["LongTermKey"]["Key"], LTK.hex().upper())
        self.assertEqual(cp["SlaveLongTermKey"]["Key"], LTK.hex().upper())

    def test_apply_le_legacy_updates_one_role_section(self):
        # Legacy pairing keeps a different key per role: only the section BlueZ
        # reads for the pairing's role is changed.
        cp = info("[LongTermKey]\nKey=11\n[PeripheralLongTermKey]\nKey=00\n")
        core.apply_le(cp, {"LTK": LTK}, True)
        self.assertEqual(cp["LongTermKey"]["Key"], LTK.hex().upper())
        self.assertEqual(cp["PeripheralLongTermKey"]["Key"], "00")
        cp = info("[PeripheralLongTermKey]\nKey=00\n[SlaveLongTermKey]\nKey=00\n")
        core.apply_le(cp, {"LTK": LTK}, True)
        self.assertEqual(cp["PeripheralLongTermKey"]["Key"], LTK.hex().upper())
        self.assertEqual(cp["SlaveLongTermKey"]["Key"], "00")

    def test_device_id(self):
        self.assertIsNone(core.device_id(info("[General]\nName=x\n")))
        cp = info("[DeviceID]\nSource=2\nVendor=13652\nProduct=62981\nVersion=2048\n")
        self.assertEqual(core.device_id(cp), (2, 13652, 62981, 2048))
        self.assertTrue(core.same_device(core.device_id(cp), (2, 13652, 62981, 0)))
        self.assertFalse(core.same_device(core.device_id(cp), (2, 9639, 64160, 1288)))
        self.assertFalse(core.same_device(core.device_id(cp), None))
        self.assertFalse(core.same_device(None, None))

    def test_find_moved(self):
        names = ["E5:C6:A1:B2:C3:99", "11:22:33:44:55:66", "cache"]
        self.assertEqual(core.find_moved(names, LE, set()), "E5:C6:A1:B2:C3:99")
        self.assertIsNone(core.find_moved(names, LE, {"e5c6a1b2c399"}))
        self.assertIsNone(core.find_moved(names + ["E5:C6:A1:B2:C3:98"], LE, set()))
        self.assertIsNone(core.find_moved(["E5:C6:A1:B2:C3:D4"], LE, set()))


class HiveChangeTests(unittest.TestCase):
    def synced_le(self):
        cp = info(LE_INFO)
        core.apply_le(cp, WINDOWS[ADAPTER]["le"][LE], True)
        return cp

    def test_nothing_when_windows_matches(self):
        self.assertEqual(core.hive_changes(ADAPTER, LE, self.synced_le(), WINDOWS, True), [])
        classic = info(f"[LinkKey]\nKey={LINK.hex().upper()}\n")
        self.assertEqual(core.hive_changes(ADAPTER, CLASSIC, classic, WINDOWS, True), [])

    def test_changed_values_only(self):
        le = self.synced_le()
        le["LongTermKey"]["Key"] = "11" * 16
        le["LongTermKey"]["Rand"] = "1"
        self.assertEqual(core.hive_changes(ADAPTER, LE, le, WINDOWS, True), [
            (ADAPTER, LE, "LTK", core.REG_BINARY, b"\x11" * 16),
            (ADAPTER, LE, "ERand", core.REG_QWORD, (1).to_bytes(8, "little")),
        ])
        classic = info("[LinkKey]\nKey=" + "22" * 16 + "\n")
        self.assertEqual(core.hive_changes(ADAPTER, CLASSIC, classic, WINDOWS, True),
                         [(ADAPTER, None, CLASSIC, core.REG_BINARY, b"\x22" * 16)])

    def test_irk_reversed_back(self):
        self.assertEqual(core.hive_changes(ADAPTER, LE, self.synced_le(), WINDOWS, False),
                         [(ADAPTER, LE, "IRK", core.REG_BINARY, IRK[::-1])])

    def test_unknown_to_windows_is_skipped(self):
        classic = info("[LinkKey]\nKey=" + "22" * 16 + "\n")
        self.assertEqual(core.hive_changes(ADAPTER, "112233445566", classic, WINDOWS, True), [])
        self.assertEqual(core.hive_changes("aabbccddeeff", LE, info(LE_INFO), WINDOWS, True), [])

    def test_value_bytes(self):
        self.assertEqual(core.value_bytes(EDIV, core.REG_DWORD), b"\x34\x12\x00\x00")
        self.assertEqual(core.value_bytes(1, core.REG_QWORD), b"\x01" + b"\x00" * 7)
        self.assertEqual(core.value_bytes(b"\x01", core.REG_BINARY), b"\x01")
        self.assertIsNone(core.value_bytes(None, core.REG_BINARY))

    def test_round_trip_linux_to_windows_to_linux(self):
        le = self.synced_le()
        le["LongTermKey"]["Key"] = "33" * 16
        win = windows()
        for _, sub, name, t, data in core.hive_changes(ADAPTER, LE, le, win, True):
            win[ADAPTER]["le"][sub][name] = data if t == core.REG_BINARY else int.from_bytes(data, "little")
        self.assertTrue(core.in_sync(le, None, win[ADAPTER]["le"][LE], True))


class SyncTests(unittest.TestCase):
    LE_VALS = WINDOWS[ADAPTER]["le"][LE]

    def test_fingerprints(self):
        cp = info(LE_INFO)
        fp = core.linux_fingerprint(cp)
        self.assertEqual(len(fp), 16)
        self.assertNotIn("AAAA", fp)
        self.assertEqual(core.linux_fingerprint(core.clone_info(cp)), fp)
        cp["LongTermKey"]["Rand"] = "3"
        self.assertNotEqual(core.linux_fingerprint(cp), fp)
        self.assertIsNone(core.linux_fingerprint(info("[General]\nName=x\n")))
        w = core.windows_fingerprint(None, self.LE_VALS)
        self.assertNotEqual(core.windows_fingerprint(None, dict(self.LE_VALS, EDIV=1)), w)
        self.assertNotEqual(core.windows_fingerprint(LINK, None), core.windows_fingerprint(None, None))
        self.assertIsNone(core.windows_fingerprint(None, None))

    def test_in_sync(self):
        cp = info(LE_INFO)
        self.assertFalse(core.in_sync(cp, None, self.LE_VALS, True))
        core.apply_le(cp, self.LE_VALS, True)
        self.assertTrue(core.in_sync(cp, None, self.LE_VALS, True))
        self.assertFalse(core.in_sync(cp, None, self.LE_VALS, False))  # IRK order matters
        classic = info(f"[LinkKey]\nKey={LINK.hex().upper()}\n")
        self.assertTrue(core.in_sync(classic, LINK, None, True))
        self.assertFalse(core.in_sync(classic, b"\x01" * 16, None, True))

    def test_in_sync_missing_section_counts_as_difference(self):
        # Fedora paired the device as classic only, Windows as LE only: the sides
        # do not hold the same keys, so this is not "in sync".
        classic = info(f"[LinkKey]\nKey={LINK.hex().upper()}\n")
        self.assertFalse(core.in_sync(classic, None, self.LE_VALS, True))
        le = info(LE_INFO)
        core.apply_le(le, self.LE_VALS, True)
        self.assertFalse(core.in_sync(le, LINK, None, True))

    def test_in_sync_leaves_info_alone(self):
        cp = info(LE_INFO)
        core.in_sync(cp, None, self.LE_VALS, True)
        self.assertEqual(cp["LongTermKey"]["Key"], "A" * 32)

    def test_decide(self):
        last = {"linux": "L1", "windows": "W1"}
        self.assertEqual(core.decide(True, "L2", "W2", None), "same")
        self.assertEqual(core.decide(False, "L1", "W1", None), "conflict")
        self.assertEqual(core.decide(False, "L1", "W2", last), "to_linux")
        self.assertEqual(core.decide(False, "L2", "W1", last), "to_windows")
        self.assertEqual(core.decide(False, "L2", "W2", last), "conflict")
        self.assertEqual(core.decide(False, "L1", "W1", last), "conflict")

    def test_newest(self):
        self.assertEqual(core.newest(200, 100), "linux")
        self.assertEqual(core.newest(100, 200), "windows")
        self.assertIsNone(core.newest(100, 100))
        self.assertIsNone(core.newest(None, 100))


class StatusSummaryTests(unittest.TestCase):
    def test_summary(self):
        self.assertEqual(core.status_summary(None)[0], "unknown")
        dev = lambda state: {"device": "x", "state": state}
        self.assertEqual(core.status_summary({"devices": [dev("same"), dev("same")]}),
                         ("ok", "2 device(s) in sync."))
        level, text = core.status_summary({"devices": [dev("same"), dev("conflict")],
                                           "warnings": ["Fast Startup is on"]})
        self.assertEqual(level, "attention")
        self.assertIn("Fast Startup", text)
        self.assertIn("1 device(s) need you", text)
        self.assertIn("waiting", core.status_summary({"devices": [dev("to_windows")]})[1])
        level, text = core.status_summary({"devices": [dev("same"), dev("only_linux"), dev("only_windows")]})
        self.assertEqual(level, "ok")
        self.assertIn("1 device(s) in sync.", text)
        self.assertIn("2 device(s) are paired on one side only", text)


class PartitionTests(unittest.TestCase):
    def test_ntfs_partitions(self):
        lsblk = {"blockdevices": [{"path": "/dev/nvme0n1", "fstype": None, "children": [
            {"path": "/dev/nvme0n1p1", "uuid": "ABCD-1234", "fstype": "vfat", "mountpoints": ["/boot/efi"]},
            {"path": "/dev/nvme0n1p3", "uuid": "F00D", "fstype": "ntfs", "label": None,
             "size": "200G", "mountpoints": ["/run/media/x/F00D"]},
            {"path": "/dev/nvme0n1p4", "uuid": "BEEF", "fstype": "ntfs", "label": "Data",
             "size": "1T", "mountpoints": [None]},
            {"path": "/dev/nvme0n1p5", "uuid": None, "fstype": "ntfs"},
        ]}]}
        self.assertEqual(core.ntfs_partitions(lsblk), [
            {"source": "UUID=F00D", "path": "/dev/nvme0n1p3", "label": "", "size": "200G",
             "mounts": ["/run/media/x/F00D"]},
            {"source": "UUID=BEEF", "path": "/dev/nvme0n1p4", "label": "Data", "size": "1T",
             "mounts": []},
        ])
        self.assertEqual(core.ntfs_partitions({}), [])


if __name__ == "__main__":
    unittest.main()
