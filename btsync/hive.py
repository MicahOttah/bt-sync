# SPDX-License-Identifier: GPL-3.0-or-later
"""Read and write the Bluetooth keys in a Windows SYSTEM hive file. Needs python3-hivex."""
import os
import shutil

from . import core

KEYS_PATH = ("Services", "BTHPORT", "Parameters", "Keys")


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


def read_model(path):
    """SYSTEM hive -> Windows key model (see btsync/core.py)."""
    h = _open(path)
    model = {}
    for an in h.node_children(_keys(h)):
        entry = model.setdefault(h.node_name(an).lower(), {"classic": {}, "le": {}})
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
