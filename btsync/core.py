# SPDX-License-Identifier: GPL-3.0-or-later
"""Key-mapping logic for bt-sync, free of file, registry and terminal I/O.

Windows key model, as read from the SYSTEM hive:
    {adapter_flat: {"classic": {dev_flat: bytes},
                    "le": {dev_flat: {value_name: bytes | int}},
                    "names": {dev_flat: device name},
                    "ids": {dev_flat: (source, vendor, product, version)}}}
BlueZ "info" files are handled as configparser objects already in memory.
"""
import configparser
import hashlib
import re

REG_BINARY, REG_DWORD, REG_QWORD = 3, 4, 11
LTK_SECTIONS = ("LongTermKey", "PeripheralLongTermKey", "SlaveLongTermKey")
HEX12 = re.compile(r"^[0-9a-fA-F]{12}$")


def colon(mac):
    """'5c80b68e78ed' or '5C:80:...' -> '5C:80:B6:8E:78:ED'"""
    h = flat(mac)
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).upper()


def flat(mac):
    """'5C:80:B6:8E:78:ED' -> '5c80b68e78ed'"""
    return mac.replace(":", "").replace("-", "").lower()


def irk_to_linux(data, reverse):
    return (data[::-1] if reverse else data).hex().upper()


def irk_to_windows(hexstr, reverse):
    b = bytes.fromhex(hexstr)
    return b[::-1] if reverse else b


# ------------------------------------------------------- BlueZ info edits
def ltk_section(cp):
    """Name of the LTK section in a BlueZ info file, or None."""
    return next((s for s in LTK_SECTIONS if cp.has_section(s)), None)


def find_moved(names, dev, win_devs):
    """LE devices with rolling addresses: among the device folder names of one
    adapter, find the single one whose MAC differs from dev only in the last
    byte and is not itself known to Windows. Returns that name or None."""
    cands = [n for n in names
             if HEX12.match(flat(n)) and flat(n) != dev
             and flat(n)[:10] == dev[:10] and flat(n) not in win_devs]
    return cands[0] if len(cands) == 1 else None


def device_id(cp):
    """The Bluetooth Device ID (PnP ID) a BlueZ info holds, or None.

    BlueZ keeps it in the [DeviceID] section: Source, Vendor, Product, Version.
    Windows keeps the same record for a paired device, so the two sides can
    tell that a device is the same one even when the address differs."""
    if not cp.has_section("DeviceID"):
        return None
    section = cp["DeviceID"]

    def number(name):
        try:
            return int(section.get(name, 0))
        except ValueError:
            return 0

    source, vendor, product = number("Source"), number("Vendor"), number("Product")
    if not vendor and not product:
        return None
    return (source, vendor, product, number("Version"))


def same_device(first, second):
    """True when two Device IDs (see device_id) name the same device model."""
    return first is not None and second is not None and first[:3] == second[:3]


def ltk_groups(cp, vals, create=False):
    """BlueZ sections to write the LE key of a Windows pairing into.

    BlueZ reads LongTermKey when it is the central, and PeripheralLongTermKey
    when it is the peripheral (SlaveLongTermKey is the older name for that
    section and is only read when PeripheralLongTermKey is missing). Secure
    Connections (the Windows entry carries a CSRK) has one key for both roles;
    legacy pairing has one key per role, and BlueZ writes the peripheral's."""
    central = [s for s in ("LongTermKey",) if cp.has_section(s)]
    peripheral = [s for s in ("PeripheralLongTermKey", "SlaveLongTermKey")
                  if cp.has_section(s)][:1]
    present = central + peripheral
    if present:
        return present if vals.get("CSRK") else present[:1]
    if not create:
        return []
    if vals.get("CSRK"):
        return ["LongTermKey", "PeripheralLongTermKey"]
    return ["PeripheralLongTermKey", "SlaveLongTermKey"]


def apply_classic(cp, key, create=False):
    """Put a Windows link key into a BlueZ info. Returns 'missing', 'same' or 'updated'.
    With create, a [LinkKey] section is added when the info has none."""
    if not cp.has_section("LinkKey"):
        if not create:
            return "missing"
        cp.add_section("LinkKey")
        cp["LinkKey"]["Type"] = "4"
    new = key.hex().upper()
    if cp["LinkKey"].get("Key") == new:
        return "same"
    cp["LinkKey"]["Key"] = new
    return "updated"


def apply_le(cp, vals, reverse_irk, create=False):
    """Put Windows LE values into a BlueZ info.
    Returns (section name or None if no LTK section, whether anything changed).
    With create, the LTK and IRK sections are added when the info has none."""
    groups = ltk_groups(cp, vals, create)
    if not groups:
        return None, False
    sec = ltk_section(cp) or groups[0]
    before = {k: dict(cp[k]) for k in cp.sections()}
    for group in groups:
        if not cp.has_section(group):
            cp.add_section(group)
        cp[group]["Key"] = vals["LTK"].hex().upper()
        if vals.get("KeyLength"):
            cp[group]["EncSize"] = str(vals["KeyLength"])
        if "EDIV" in vals:
            cp[group]["EDiv"] = str(vals["EDIV"])
        if "ERand" in vals:
            cp[group]["Rand"] = str(vals["ERand"])
    if "IRK" in vals and (cp.has_section("IdentityResolvingKey") or create):
        if not cp.has_section("IdentityResolvingKey"):
            cp.add_section("IdentityResolvingKey")
        cp["IdentityResolvingKey"]["Key"] = irk_to_linux(vals["IRK"], reverse_irk)
    return sec, before != {k: dict(cp[k]) for k in cp.sections()}


# --------------------------------------------------- SYSTEM hive output
def value_bytes(v, t):
    """A value from the Windows key model -> its raw registry bytes for type t."""
    if isinstance(v, int):
        return v.to_bytes(4 if t == REG_DWORD else 8, "little")
    return v


def hive_changes(adapter, dev, cp, win, reverse_irk):
    """BlueZ info of one device -> registry values to set so Windows uses the same keys.
    Only values Windows already has a place for are planned: a classic device must
    already have a key value, an LE device must already have a subkey. Values Windows
    already holds are skipped. Returns [(adapter, LE subkey or None, name, type, data)]."""
    entry = win.get(adapter, {"classic": {}, "le": {}})
    out = []
    if cp.has_section("LinkKey") and dev in entry["classic"]:
        key = bytes.fromhex(cp["LinkKey"]["Key"])
        if entry["classic"][dev] != key:
            out.append((adapter, None, dev, REG_BINARY, key))
    sec = ltk_section(cp)
    if sec and dev in entry["le"]:
        s, cur = cp[sec], entry["le"][dev]
        want = [("LTK", REG_BINARY, bytes.fromhex(s["Key"]))]
        if "EDiv" in s:
            want.append(("EDIV", REG_DWORD, int(s["EDiv"]).to_bytes(4, "little")))
        if "Rand" in s:
            want.append(("ERand", REG_QWORD, int(s["Rand"]).to_bytes(8, "little")))
        if cp.has_section("IdentityResolvingKey"):
            want.append(("IRK", REG_BINARY,
                         irk_to_windows(cp["IdentityResolvingKey"]["Key"], reverse_irk)))
        out += [(adapter, dev, n, t, d) for n, t, d in want if value_bytes(cur.get(n), t) != d]
    return out


# ------------------------------------------------------- two-way sync
# Each side's keys for one device are reduced to a fingerprint (a hash, never the
# keys). The fingerprints saved after the last sync tell which side changed since.

def _fingerprint(parts):
    if not any(v is not None for _, v in parts):
        return None
    text = ";".join(f"{k}={'' if v is None else v}" for k, v in parts)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def linux_fingerprint(cp):
    """Fingerprint of the keys in one BlueZ info, or None if it holds none."""
    sec = ltk_section(cp)
    return _fingerprint([
        ("link", cp.get("LinkKey", "Key", fallback=None)),
        ("ltk", cp.get(sec, "Key", fallback=None) if sec else None),
        ("ediv", cp.get(sec, "EDiv", fallback=None) if sec else None),
        ("rand", cp.get(sec, "Rand", fallback=None) if sec else None),
        ("irk", cp.get("IdentityResolvingKey", "Key", fallback=None)),
    ])


def windows_fingerprint(classic, le):
    """Fingerprint of one device's Windows keys (link key bytes and/or LE values)."""
    le = le or {}
    return _fingerprint([
        ("link", classic.hex() if classic else None),
        ("ltk", le["LTK"].hex() if "LTK" in le else None),
        ("ediv", le.get("EDIV")),
        ("rand", le.get("ERand")),
        ("irk", le["IRK"].hex() if "IRK" in le else None),
    ])


def clone_info(cp):
    copy = configparser.ConfigParser(interpolation=None, strict=False)
    copy.optionxform = str
    copy.read_dict({s: dict(cp[s]) for s in cp.sections()})
    return copy


def in_sync(cp, classic, le, reverse_irk):
    """True when both sides hold the same keys for this device.

    A key the Linux side has no place for counts as a difference: the sides
    then hold different keys for the same device, even when the keys that are
    there do match."""
    trial = clone_info(cp)
    if classic is not None and apply_classic(trial, classic) != "same":
        return False
    if le and "LTK" in le:
        sec, changed = apply_le(trial, le, reverse_irk)
        if sec is None or changed:
            return False
    return True


def decide(synced, linux_fp, windows_fp, last):
    """Which way one device should go.
    synced: both sides already hold the same keys (see in_sync).
    last: {"linux": fp, "windows": fp} saved at the last sync, or None.
    Returns 'same', 'to_linux', 'to_windows' or 'conflict'. A conflict (both sides
    changed, or no record of a last sync) is never resolved here: the owner decides."""
    if synced:
        return "same"
    if not last:
        return "conflict"
    linux_changed = linux_fp != last.get("linux")
    windows_changed = windows_fp != last.get("windows")
    if windows_changed and not linux_changed:
        return "to_linux"
    if linux_changed and not windows_changed:
        return "to_windows"
    return "conflict"


def newest(linux_time, windows_time):
    """Side holding the newer pairing, from timestamps in seconds; None if unknown."""
    if linux_time is None or windows_time is None or linux_time == windows_time:
        return None
    return "linux" if linux_time > windows_time else "windows"


STATE_LABELS = {"same": "in sync", "to_linux": "Windows -> Fedora",
                "to_windows": "Fedora -> Windows", "moved": "Windows -> Fedora (new address)",
                "only_linux": "only paired in Fedora", "only_windows": "only paired in Windows",
                "conflict": "conflict"}


def status_summary(status):
    """status.json contents (or None) -> (level, text) for the tray.
    level: 'unknown' (no sync yet), 'attention' (warnings or conflicts), or 'ok'."""
    if not status:
        return "unknown", "No sync has run yet."
    devices = status.get("devices", [])
    conflicts = sum(d["state"] == "conflict" for d in devices)
    waiting = sum(d["state"] in ("to_linux", "to_windows", "moved") for d in devices)
    synced = sum(d["state"] == "same" for d in devices)
    one_side = sum(d["state"] in ("only_linux", "only_windows") for d in devices)
    lines = list(status.get("warnings", []))
    if conflicts:
        lines.append(f"{conflicts} device(s) need you to pick a side.")
    if waiting:
        lines.append(f"{waiting} device(s) waiting for the next sync.")
    level = "attention" if lines else "ok"
    if not lines:
        lines.append(f"{synced} device(s) in sync.")
    if one_side:
        lines.append(f"{one_side} device(s) are paired on one side only. Pair each one on the "
                     f"other side too, then sync and keep the side you paired last.")
    return level, "\n".join(lines)


# ------------------------------------------------------------ partitions
def ntfs_partitions(lsblk):
    """Parsed `lsblk -J -o PATH,UUID,FSTYPE,LABEL,SIZE,MOUNTPOINTS` ->
    [{"source": "UUID=...", "path", "label", "size", "mounts": [...]}] for NTFS."""
    found = []

    def walk(devs):
        for d in devs:
            if d.get("fstype") == "ntfs" and d.get("uuid"):
                found.append({"source": f"UUID={d['uuid']}", "path": d.get("path", ""),
                              "label": d.get("label") or "", "size": d.get("size") or "",
                              "mounts": [m for m in d.get("mountpoints") or [] if m]})
            walk(d.get("children") or [])

    walk(lsblk.get("blockdevices", []))
    return found
