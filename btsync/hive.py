# SPDX-License-Identifier: GPL-3.0-or-later
"""Read and write the Bluetooth keys in a Windows SYSTEM hive file. Needs python3-hivex."""
import os
import shutil

from . import core

KEYS_PATH = ("Services", "BTHPORT", "Parameters", "Keys")
DEVICES_PATH = ("Services", "BTHPORT", "Parameters", "Devices")


class HiveError(Exception):
    pass


def _open(path, write=False):
    try:
        import hivex
    except ImportError:
        raise HiveError("the Windows hive needs python3-hivex:  sudo dnf install python3-hivex")
    return hivex.Hivex(str(path), write=write)


def _child(h, node, parts):
    for part in parts:
        node = h.node_get_child(node, part)
        if not node:
            return None
    return node


def _dword(h, node, name):
    v = h.node_get_value(node, name) if node else None
    return int.from_bytes(h.value_value(v)[1][:4], "little") if v else None


def _control_set(h):
    current = _dword(h, h.node_get_child(h.root(), "Select"), "Current")
    cs = h.node_get_child(h.root(), f"ControlSet{current:03d}") if current else None
    if not cs:
        raise HiveError("no current ControlSet. Is this the Windows SYSTEM hive?")
    return cs


def _keys(h):
    node = _child(h, _control_set(h), KEYS_PATH)
    if not node:
        raise HiveError("no BTHPORT\\Parameters\\Keys in this hive")
    return node


def _text(data):
    """A name value (REG_BINARY): UTF-8 or UTF-16 text, without the trailing zero."""
    for enc in ("utf-8", "utf-16-le"):
        try:
            text = data.decode(enc).rstrip("\x00")
        except UnicodeDecodeError:
            continue
        if text.isprintable():
            return text
    return ""


def read_ids(h):
    """The Bluetooth Device ID (PnP ID) Windows knows each paired device by:
    {address: (source, vendor, product, version)}.

    Windows keeps it under Parameters\\Devices\\<address> as VIDType, VID, PID
    and Version. BlueZ keeps the same record in the [DeviceID] section of an
    info file, so both sides can name the same device even when the address
    differs."""
    node = _child(h, _control_set(h), DEVICES_PATH)
    ids = {}
    if not node:
        return ids
    for dev in h.node_children(node):
        found = {}
        for v in h.node_values(dev):
            name, (t, data) = h.value_key(v), h.value_value(v)
            if t == core.REG_DWORD and name in ("VIDType", "VID", "PID", "Version"):
                found[name] = int.from_bytes(data[:4], "little")
        if "VID" in found or "PID" in found:
            ids[h.node_name(dev).lower()] = (found.get("VIDType", 0), found.get("VID", 0),
                                             found.get("PID", 0), found.get("Version", 0))
    return ids


def read_names(h):
    """Names Windows knows the paired devices by: {address: name}.
    Windows keeps them under Parameters\\Devices\\<address> (Name, LEName)."""
    node = _child(h, _control_set(h), DEVICES_PATH)
    names = {}
    if not node:
        return names
    for dev in h.node_children(node):
        found = {}
        for v in h.node_values(dev):
            name = h.value_key(v)
            if name in ("Name", "LEName"):
                _, data = h.value_value(v)
                found[name] = _text(data)
        text = found.get("Name") or found.get("LEName")
        if text:
            names[h.node_name(dev).lower()] = text
    return names


def read_model(path):
    """SYSTEM hive -> Windows key model (see btsync/core.py)."""
    h = _open(path)
    model = {}
    names = read_names(h)
    ids = read_ids(h)
    for an in h.node_children(_keys(h)):
        entry = model.setdefault(h.node_name(an).lower(),
                                 {"classic": {}, "le": {}, "names": {}, "ids": {}})
        for v in h.node_values(an):
            name = h.value_key(v)
            t, data = h.value_value(v)
            if core.HEX12.match(name) and t == core.REG_BINARY:
                entry["classic"][name.lower()] = bytes(data)
        for dn in h.node_children(an):
            vals = {}
            for v in h.node_values(dn):
                t, data = h.value_value(v)
                if t == core.REG_DWORD:
                    vals[h.value_key(v)] = int.from_bytes(data[:4], "little")
                elif t == core.REG_QWORD:
                    vals[h.value_key(v)] = int.from_bytes(data[:8], "little")
                else:
                    vals[h.value_key(v)] = bytes(data)
            entry["le"][h.node_name(dn).lower()] = vals
    for adapter, entry in model.items():
        entry["names"] = {dev: names[dev] for dev in list(entry["classic"]) + list(entry["le"])
                          if dev in names}
        entry["ids"] = {dev: ids[dev] for dev in list(entry["classic"]) + list(entry["le"])
                        if dev in ids}
    return model


def _unix_time(filetime):
    """Windows FILETIME (100 ns steps since 1601) -> seconds since 1970."""
    return filetime / 10_000_000 - 11_644_473_600 if filetime else None


def read_times(path):
    """Last-write time of each device's keys: {adapter: {"classic": t, "le": {dev: t}}}.
    Classic keys share one time, the adapter key's, so it is only a rough guide."""
    h = _open(path)
    return {h.node_name(an).lower(): {
                "classic": _unix_time(h.node_timestamp(an)),
                "le": {h.node_name(dn).lower(): _unix_time(h.node_timestamp(dn))
                       for dn in h.node_children(an)}}
            for an in h.node_children(_keys(h))}


def write_problems(path):
    """Reasons it is not safe to write this hive now; empty when it is."""
    with open(path, "rb") as f:
        head = f.read(12)
    if head[:4] != b"regf":
        return ["not a Windows registry hive"]
    problems = []
    if head[4:8] != head[8:12]:
        problems.append("the hive has changes Windows has not saved yet; "
                        "boot Windows and shut it down fully first")
    h = _open(path)
    power = _child(h, _control_set(h), ("Control", "Session Manager", "Power"))
    if _dword(h, power, "HiberbootEnabled"):
        problems.append("Windows Fast Startup is on; turn it off in Windows first")
    return problems


def backup(path, folder, stamp):
    """Copy the hive into folder (owner-only) and return the copy's path."""
    out = os.path.join(folder, f"windows-SYSTEM-backup-{stamp}")
    shutil.copy2(path, out)
    os.chmod(out, 0o600)
    return out


def write(path, changes):
    """Apply [(adapter, LE subkey or None, name, type, data)] to the hive at path.
    The result goes to a new file beside it, is read back and checked, and only
    then replaces the original. On any failure the original is left untouched."""
    h = _open(path, write=True)
    keys = _keys(h)
    for adapter, sub, name, t, data in changes:
        node = _child(h, keys, [adapter] + ([sub] if sub else []))
        if not node:
            raise HiveError(f"{adapter}\\{sub or ''} not found in the hive")
        h.node_set_value(node, {"key": name, "t": t, "value": data})
    new = f"{path}.bt-sync-new"
    h.commit(new)
    try:
        check = read_model(new)
        for adapter, sub, name, t, data in changes:
            got = check[adapter]["le"][sub].get(name) if sub else check[adapter]["classic"].get(name)
            if core.value_bytes(got, t) != data:
                raise HiveError(f"read-back check failed for {adapter}\\{sub or ''} {name}")
        os.replace(new, path)
    finally:
        if os.path.exists(new):
            os.unlink(new)
