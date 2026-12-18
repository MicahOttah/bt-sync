#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""
bt-sync  -  share Bluetooth pairing keys between Fedora (BlueZ) and Windows on a
dual-boot PC, by reading and writing the Windows registry (SYSTEM hive) directly.

Works with classic devices (LinkKey) and Bluetooth LE devices (LTK / IRK / ERand /
EDIV), including LE devices that changed address between pairings.

Run it with no arguments for a menu. It needs python3-hivex, a Windows partition
that is not BitLocker-encrypted, and Windows Fast Startup turned off.

Commands, for the service and scripts:
    status   show each device and what a sync would do (changes nothing)
    sync     copy whichever side changed since the last sync. Conflicts (both
             sides changed, or the first sync) are only recorded, in
             /var/lib/bt-sync/pending.json, unless --resolve says what to do.
Options:  --partition UUID=...  (default: WINDOWS_PARTITION in /etc/bt-sync.conf)
          --hive PATH  --resolve newest|windows|linux  --only MAC  --dry-run  --irk-as-is
"""
import argparse
import configparser
import contextlib
import datetime
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

from btsync import core, hive
from btsync.core import (HEX12, apply_classic, apply_le, colon, decide, flat, hive_changes,
                         in_sync, linux_fingerprint, windows_fingerprint)
from btsync.hive import HiveError

BT_DIR = Path("/var/lib/bluetooth")
STATE_DIR = Path("/var/lib/bt-sync")
CONF = Path("/etc/bt-sync.conf")
MOUNT_DIR = Path("/run/bt-sync/windows")
HIVE_IN_PARTITION = Path("Windows/System32/config/SYSTEM")
SERVICE = "bt-sync.service"
LOG_FILE = Path("/var/log/bt-sync.log")
LOG_LIMIT = 512 * 1024


# ---------------------------------------------------------------- helpers
def need_root():
    if os.geteuid() != 0:
        sys.exit("This needs root: run it with sudo.")


def load_info(path):
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str  # keep BlueZ key case
    cp.read(path)
    return cp


def save_info(cp, path):
    with open(path, "w") as f:
        cp.write(f, space_around_delimiters=False)


def systemctl(action):
    subprocess.run(["systemctl", action, "bluetooth"], check=False)


def bluetooth_active():
    return subprocess.run(["systemctl", "is-active", "--quiet", "bluetooth"]).returncode == 0


def backup_bluez():
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(f"/root/bluetooth-backup-{stamp}.tar.gz")
    with tarfile.open(out, "w:gz") as t:
        t.add(BT_DIR, arcname="bluetooth")
    os.chmod(out, 0o600)
    print(f"Backup of {BT_DIR} saved to {out}")


def read_json(path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def write_json(path, data, mode=0o600):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = path.with_suffix(".new")
    tmp.write_text(json.dumps(data, indent=1, sort_keys=True))
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def write_status(rows, warnings, partial=False):
    """status.json: what the GUI shows without asking for a password.
    Readable by everyone, so it holds addresses, names and states only, never keys.
    partial (a run limited by --only): update those devices, keep the others."""
    devices = [{"adapter": colon(r["adapter"]), "device": colon(r["dev"]), "name": r["name"],
                "state": r["decision"], "newer": r["newer"]} for r in rows]
    if partial:
        mine = {d["device"] for d in devices}
        old = read_json(STATE_DIR / "status.json", {}).get("devices", [])
        devices = sorted([d for d in old if d["device"] not in mine] + devices,
                         key=lambda d: (d["adapter"], d["device"]))
    write_json(STATE_DIR / "status.json", {
        "time": datetime.datetime.now().timestamp(),
        "warnings": warnings,
        "devices": devices,
    }, mode=0o644)


class Tee(io.TextIOBase):
    def __init__(self, *streams):
        self.streams = streams

    def write(self, text):
        for s in self.streams:
            s.write(text)
        return len(text)

    def flush(self):
        for s in self.streams:
            s.flush()


def append_log(title, text):
    """Add one run's output to the log. Readable by everyone: the output never holds keys.
    Past LOG_LIMIT bytes, only the newer half is kept."""
    if not text.strip():
        return
    try:
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > LOG_LIMIT:
            LOG_FILE.write_text(LOG_FILE.read_text(errors="replace")[-(LOG_LIMIT // 2):])
        with open(LOG_FILE, "a") as f:
            f.write(f"=== {datetime.datetime.now():%Y-%m-%d %H:%M:%S}  {title}\n{text.rstrip()}\n\n")
        os.chmod(LOG_FILE, 0o644)
    except OSError:
        pass


@contextlib.contextmanager
def logged(title):
    """Print as usual, and also append everything printed to the log."""
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(Tee(sys.stdout, out)):
            yield
    finally:
        append_log(title, out.getvalue())


def read_conf():
    try:
        lines = CONF.read_text().splitlines()
    except OSError:
        return {}
    return dict(line.strip().split("=", 1) for line in lines
                if "=" in line and not line.strip().startswith("#"))


def write_conf(partition):
    CONF.write_text("# bt-sync settings, read by bt-sync and bt-sync.service\n"
                    f"WINDOWS_PARTITION={partition}\n")


def wanted(dev, args):
    return not args.only or flat(dev) in {flat(m) for m in args.only}


# ------------------------------------------------------------ BlueZ side
def find_moved(adir, dev, win_devs):
    """LE devices with rolling addresses: see btsync.core.find_moved."""
    name = core.find_moved([p.name for p in adir.iterdir() if p.is_dir()], dev, win_devs)
    return adir / name if name else None


def linux_devices(args):
    """Yield (adapter, dev, folder, info, name) for every wanted paired device in BlueZ."""
    for adir in sorted(p for p in BT_DIR.iterdir() if p.is_dir() and HEX12.match(flat(p.name))):
        for ddir in sorted(p for p in adir.iterdir() if p.is_dir() and HEX12.match(flat(p.name))):
            dev = flat(ddir.name)
            if (ddir / "info").exists() and wanted(dev, args):
                cp = load_info(ddir / "info")
                yield flat(adir.name), dev, ddir, cp, cp.get("General", "Name", fallback="")


def import_model(model, args):
    """Copy the Windows keys in model into BlueZ. Returns the number of devices updated.
    The caller backs up and stops bluetooth first.
    model["moved"] holds {win_dev: linux_dev} for devices matched by Device ID."""
    changed = 0
    for adapter, data in model.items():
        adir = BT_DIR / colon(adapter)
        if not adir.is_dir():
            print(f"Skip adapter {colon(adapter)}: not present in {BT_DIR}")
            continue
        win_devs = set(data["classic"]) | set(data["le"])
        moved = data.get("moved", {})

        def folder_for(dev, can_move):
            """(BlueZ folder of a Windows device, rename note).
            The device may be known in Linux under another address: matched by
            Device ID (moved), or an LE address that rolled (find_moved)."""
            new = adir / colon(dev)
            if (new / "info").exists():
                return new, ""
            old_dev = moved.get(dev)
            old = adir / colon(old_dev) if old_dev else \
                (find_moved(adir, dev, win_devs) if can_move else None)
            if old is None or not (old / "info").exists():
                return None, f"{colon(dev)}: not paired in Linux, skipped"
            note = f"{old.name} -> {new.name}: renaming (device changed address)"
            if args.dry_run:
                return old, note
            old.rename(new)
            stale = adir / "cache" / old.name
            if stale.exists():
                stale.unlink()
            return new, note

        for dev, key in data["classic"].items():
            if not wanted(dev, args):
                continue
            folder, note = folder_for(dev, can_move=False)
            if not folder:
                print(f"  {note}")
                continue
            if note:
                print(f"  {note}")
            info = folder / "info"
            cp = load_info(info)
            result = apply_classic(cp, key, create=True)
            if result == "same" and not note:
                print(f"  {colon(dev)}: already in sync")
                continue
            print(f"  {colon(dev)}: LinkKey updated")
            if not args.dry_run:
                save_info(cp, info)
            changed += 1

        for dev, vals in data["le"].items():
            if "LTK" not in vals or not wanted(dev, args):
                continue
            folder, note = folder_for(dev, can_move=True)
            if not folder:
                print(f"  {note}")
                continue
            if note:
                print(f"  {note}")
            info = folder / "info"
            cp = load_info(info)
            sec, le_changed = apply_le(cp, vals, not args.irk_as_is, create=True)
            if not sec:
                print(f"  {colon(dev)}: Linux has no LongTermKey section, skipped")
                continue
            if not le_changed and folder.name == colon(dev) and not note:
                print(f"  {colon(dev)}: already in sync")
                continue
            print(f"  {colon(dev)}: LE keys updated ({sec})")
            if not args.dry_run:
                save_info(cp, info)
            changed += 1
    return changed


# ---------------------------------------------------------- Windows side
@contextlib.contextmanager
def windows_hive(args, write):
    """Path of the Windows SYSTEM hive: --hive as given, or the one on the Windows
    partition. A partition that is not mounted yet is mounted under /run/bt-sync
    while in use (read-only unless write). Yields None when there is neither."""
    if args.hive:
        yield Path(args.hive)
        return
    source = args.partition or read_conf().get("WINDOWS_PARTITION")
    if not source:
        yield None
        return
    found = subprocess.run(["findmnt", "-rno", "TARGET", "--source", source],
                           capture_output=True, text=True).stdout.split("\n")[0]
    if found:
        yield Path(found) / HIVE_IN_PARTITION
        return
    MOUNT_DIR.mkdir(parents=True, exist_ok=True)
    options = "rw" if write else "ro"
    if subprocess.run(["mount", "-t", "ntfs-3g", "-o", f"{options},nosuid,nodev,noexec",
                       source, str(MOUNT_DIR)]).returncode != 0:
        print(f"WARNING: could not mount {source}.")
        yield None
        return
    try:
        yield MOUNT_DIR / HIVE_IN_PARTITION
    finally:
        subprocess.run(["umount", str(MOUNT_DIR)], check=False)


def read_windows(hive_path):
    """-> (model, {adapter: {dev: time}}, reasons the hive may not be written)."""
    if not hive_path or not hive_path.exists():
        sys.exit("Windows registry not found. Run bt-sync with no arguments to pick the "
                 "Windows partition, or pass --partition UUID=... or --hive PATH.")
    try:
        model, times = hive.read_model(hive_path), hive.read_times(hive_path)
        problems = hive.write_problems(hive_path)
    except (HiveError, OSError) as e:
        sys.exit(f"Cannot read {hive_path}: {e}")
    for problem in problems:
        print(f"WARNING: {problem}. Windows keys may be out of date and are not changed.")
    flat_times = {a: {**{d: t["classic"] for d in model.get(a, {}).get("classic", {})}, **t["le"]}
                  for a, t in times.items()}
    return model, flat_times, problems


# ------------------------------------------------------------- sync
def find_twin(linux, adapter, win_dev, entry, taken):
    """The Linux device that is the same physical device as a Windows one whose
    address differs: the same Bluetooth Device ID (PnP ID) both sides store.
    linux: the Linux devices (adapter, dev, folder, info, name); taken: the
    Linux addresses already matched to a Windows device. Returns that tuple or None."""
    win_id = entry.get("ids", {}).get(win_dev)
    if not win_id:
        return None
    cands = [t for t in linux if t[0] == adapter and (t[0], t[1]) not in taken
             and core.same_device(core.device_id(t[3]), win_id)]
    if len(cands) > 1:
        name = entry.get("names", {}).get(win_dev)
        if name:
            cands = [t for t in cands if t[4] == name]
    return cands[0] if len(cands) == 1 else None


def plan(win, times, args, state):
    """One row per device: {adapter, dev, name, decision, newer, cp}.
    decision: same, to_linux, to_windows, conflict, moved, only_linux, only_windows.
    moved rows carry linux_dev when the Linux device has another address."""
    rows, seen = [], set()
    linux = [t for t in linux_devices(args) if linux_fingerprint(t[3]) is not None]
    here = {(t[0], t[1]): t for t in linux}

    # The same device paired on both sides under different addresses: match the
    # Windows entry to the Linux device by the Device ID (PnP ID) both store.
    twins, taken = {}, set()
    for adapter, entry in win.items():
        known = set(entry["classic"]) | {d for d, v in entry["le"].items() if "LTK" in v}
        for dev in sorted(known):
            if (adapter, dev) in here or not wanted(dev, args):
                continue
            twin = find_twin(linux, adapter, dev, entry, taken)
            if twin:
                twins[(adapter, dev)] = twin
                taken.add((twin[0], twin[1]))

    for adapter, dev, ddir, cp, name in linux:
        if any((t[0], t[1]) == (adapter, dev) for t in twins.values()):
            continue  # shown once, under the address Windows knows it by
        entry = win.get(adapter)
        classic = entry["classic"].get(dev) if entry else None
        le = entry["le"].get(dev) if entry else None
        row = {"adapter": adapter, "dev": dev, "name": name, "cp": cp, "newer": None}
        if classic is None and not (le and "LTK" in le):
            rows.append({**row, "decision": "only_linux"})
            continue
        seen.add((adapter, dev))
        row["decision"] = decide(in_sync(cp, classic, le, not args.irk_as_is),
                                 linux_fingerprint(cp), windows_fingerprint(classic, le),
                                 state.get(adapter, {}).get(dev))
        row["newer"] = core.newest((ddir / "info").stat().st_mtime,
                                   times.get(adapter, {}).get(dev))
        rows.append(row)
    for adapter, entry in win.items():
        adir = BT_DIR / colon(adapter)
        known = set(entry["classic"]) | {d for d, v in entry["le"].items() if "LTK" in v}
        for dev in sorted(known):
            if (adapter, dev) in seen or not wanted(dev, args):
                continue
            row = {"adapter": adapter, "dev": dev, "name": "", "cp": None, "newer": None,
                   "decision": "only_windows"}
            twin = twins.get((adapter, dev))
            old = find_moved(adir, dev, set(entry["classic"]) | set(entry["le"])) \
                if dev in entry["le"] and adir.is_dir() and not twin else None
            if twin:
                row.update(decision="moved", name=twin[4], cp=twin[3], linux_dev=twin[1],
                           newer=core.newest((twin[2] / "info").stat().st_mtime,
                                             times.get(adapter, {}).get(dev)))
            elif old:
                row.update(decision="moved",
                           name=load_info(old / "info").get("General", "Name", fallback=""))
            rows.append(row)
    return rows


def show(rows):
    for r in rows:
        label = core.STATE_LABELS[r["decision"]] if r["decision"] != "conflict" \
            else f"CONFLICT (newer: {r['newer'] or 'unknown'})"
        print(f"  {colon(r['dev'])}  {label:32} {r['name']}")


def record_state(win, args, state):
    """Save fingerprints of every device that is now the same on both sides."""
    for adapter, dev, ddir, cp, name in linux_devices(args):
        entry = win.get(adapter)
        classic = entry["classic"].get(dev) if entry else None
        le = entry["le"].get(dev) if entry else None
        if (classic is not None or (le and "LTK" in le)) and in_sync(cp, classic, le, not args.irk_as_is):
            state.setdefault(adapter, {})[dev] = {"linux": linux_fingerprint(cp),
                                                  "windows": windows_fingerprint(classic, le)}
    write_json(STATE_DIR / "state.json", state)


def run_sync(args, ask=None, apply=True):
    """Show the plan and, if apply, carry it out. Conflicts are settled by --resolve,
    else by ask(row) -> 'windows' | 'linux' | None, else only recorded."""
    need_root()
    state = read_json(STATE_DIR / "state.json", {})
    with windows_hive(args, write=apply and not args.dry_run) as hive_path:
        win, times, problems = read_windows(hive_path)
        can_write = not problems
        rows = plan(win, times, args, state)
        if not rows:
            print("No paired devices found.")
        show(rows)
        if not apply:
            if not args.dry_run:
                write_status(rows, problems, partial=bool(args.only))
            return
        for r in rows:
            if r["decision"] == "conflict":
                pick = (r["newer"] if args.resolve == "newest" else args.resolve) if args.resolve \
                    else ask(r) if ask else None
                r["decision"] = {"linux": "to_windows", "windows": "to_linux"}.get(pick, "conflict")
        if args.dry_run:
            print("\nDry run, nothing written.")
            return

        to_linux = {}
        for r in rows:
            if r["decision"] in ("to_linux", "moved"):
                entry = to_linux.setdefault(r["adapter"], {"classic": {}, "le": {}})
                for kind in ("classic", "le"):
                    if r["dev"] in win[r["adapter"]][kind]:
                        entry[kind][r["dev"]] = win[r["adapter"]][kind][r["dev"]]
                if r.get("linux_dev"):
                    entry.setdefault("moved", {})[r["dev"]] = r["linux_dev"]
        to_windows = [c for r in rows if r["decision"] == "to_windows"
                      for c in hive_changes(r["adapter"], r["dev"], r["cp"], win, not args.irk_as_is)]
        conflicts = [{"adapter": colon(r["adapter"]), "device": colon(r["dev"]), "name": r["name"],
                      "newer": r["newer"]} for r in rows if r["decision"] == "conflict"]

        if to_linux:
            was_active = bluetooth_active()
            backup_bluez()
            if was_active:
                systemctl("stop")
            try:
                import_model(to_linux, args)
            finally:
                if was_active:
                    systemctl("start")
        if to_windows and not can_write:
            print("Fedora -> Windows changes wait for the next sync: the Windows registry "
                  "cannot be written now.")
        elif to_windows:
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            print(f"Backup of the Windows registry saved to {hive.backup(hive_path, '/root', stamp)}")
            try:
                hive.write(hive_path, to_windows)
                print(f"  {len(to_windows)} value(s) written to the Windows registry")
                win = hive.read_model(hive_path)
            except (HiveError, OSError) as e:
                print(f"WARNING: Windows registry not changed: {e}")
                problems = [*problems, f"Windows registry not changed: {e}"]
                can_write = False
        record_state(win, args, state)
        write_json(STATE_DIR / "pending.json", conflicts)
        done = {"to_linux", "moved"} | ({"to_windows"} if can_write else set())
        write_status([{**r, "decision": "same" if r["decision"] in done else r["decision"]}
                      for r in rows], problems, partial=bool(args.only))
        if conflicts:
            print(f"\n{len(conflicts)} conflict(s) left for you: run bt-sync with no "
                  f"arguments and choose Sync, or use  bt-sync sync --resolve newest")
        else:
            print("\nDone.")


# ------------------------------------------------------------- menu
def prompt(text, choices, default=None):
    while True:
        answer = input(text).strip().lower() or default
        if answer in choices:
            return answer


def choose_partition():
    out = subprocess.run(["lsblk", "-J", "-o", "PATH,UUID,FSTYPE,LABEL,SIZE,MOUNTPOINTS"],
                         capture_output=True, text=True).stdout
    parts = core.ntfs_partitions(json.loads(out or "{}"))
    if not parts:
        sys.exit("No NTFS partition found. Is Windows on this PC, and not BitLocker-encrypted?")
    print("\nWhich partition holds Windows?")
    default = "1"
    for i, p in enumerate(parts, 1):
        has_windows = any((Path(m) / HIVE_IN_PARTITION).exists() for m in p["mounts"])
        default = str(i) if has_windows else default
        print(f"  {i}) {p['path']}  {p['size']:>6}  {p['label']}"
              + ("  <- Windows found here" if has_windows else ""))
    pick = prompt(f"Number [{default}]: ", [str(i) for i in range(1, len(parts) + 1)], default)
    source = parts[int(pick) - 1]["source"]
    write_conf(source)
    print(f"Saved in {CONF}.")
    return source


def ask_conflict(row):
    newer = row["newer"]
    print(f"\n{row['name'] or 'Device'} {colon(row['dev'])} has different keys in Fedora and Windows."
          + (f" The newer pairing is in {newer.capitalize()}." if newer else
             " Which pairing is newer is unknown."))
    choices = {"n": newer, "w": "windows", "l": "linux", "s": None}
    default = "n" if newer else "s"
    answer = prompt(f"Keep [n]ewest, [w]indows, [l]inux (Fedora), or [s]kip? [{default}] ",
                    choices, default)
    return choices[answer]


def service_enabled():
    return subprocess.run(["systemctl", "is-enabled", "--quiet", SERVICE]).returncode == 0


def toggle_service():
    if service_enabled():
        print("Turning automatic sync off (this runs one last sync now).")
        subprocess.run(["systemctl", "disable", "--now", SERVICE])
    else:
        print("Turning automatic sync on: it runs at every boot and shutdown, and once now.\n"
              "Conflicts are only recorded; come back here to settle them.")
        subprocess.run(["systemctl", "enable", "--now", SERVICE])


def menu(args):
    if os.geteuid() != 0:
        print("bt-sync needs root to read the Bluetooth keys. Asking sudo:")
        os.execvp("sudo", ["sudo", sys.executable, os.path.abspath(sys.argv[0])])
    if not (args.hive or args.partition or read_conf().get("WINDOWS_PARTITION")):
        args.partition = choose_partition()
    while True:
        pending = read_json(STATE_DIR / "pending.json", [])
        print("\nbt-sync: Bluetooth keys, Fedora <-> Windows"
              + (f"   ({len(pending)} conflict(s) waiting)" if pending else "") + "\n"
              "New device? Pair it in Fedora, then in Windows, then sync here and keep Windows.\n\n"
              "  1) Show status (changes nothing)\n"
              "  2) Sync now (asks you about conflicts)\n"
              "  3) Preview a sync (changes nothing)\n"
              "  4) Change the Windows partition\n"
              f"  5) Automatic sync at boot and shutdown: {'ON' if service_enabled() else 'off'}\n"
              "  q) Quit")
        choice = prompt("Choice: ", ["1", "2", "3", "4", "5", "q"])
        print()
        if choice == "q":
            return
        titles = {"1": "status", "2": "sync", "3": "preview", "4": "change partition", "5": "service"}
        try:
            with logged(f"menu: {titles[choice]}"):
                if choice == "1":
                    run_sync(args, apply=False)
                elif choice == "2":
                    run_sync(args, ask=ask_conflict)
                elif choice == "3":
                    run_sync(argparse.Namespace(**{**vars(args), "dry_run": True}))
                elif choice == "4":
                    args.partition = choose_partition()
                else:
                    toggle_service()
        except SystemExit as e:  # keep the menu open after an error message
            if e.code not in (None, 0):
                print(e.code)


# ------------------------------------------------------- GUI helper
def namespace(**overrides):
    """Options as the command line would give them, for runs started by the helper."""
    return argparse.Namespace(**{"command": None, "partition": None, "hive": None, "resolve": None,
                                 "only": None, "dry_run": False, "irk_as_is": False, **overrides})


def handle(request, args):
    """Carry out one request from bt-sync-gui (see serve)."""
    cmd = request.get("cmd")
    base = {"partition": args.partition, "hive": args.hive, "irk_as_is": args.irk_as_is}
    if cmd == "status":
        run_sync(namespace(**base), apply=False)
    elif not args.write:
        sys.exit("This helper was started read-only.")
    elif cmd == "sync":
        for device, side in (request.get("resolutions") or {}).items():
            run_sync(namespace(**base, resolve=side, only=[device]))
        run_sync(namespace(**base))
    elif cmd == "configure":
        write_conf(request["partition"])
        print(f"Saved in {CONF}.")
    elif cmd == "service":
        action = "enable" if request.get("on") else "disable"
        result = subprocess.run(["systemctl", action, "--now", SERVICE], capture_output=True, text=True)
        print((result.stdout + result.stderr).strip() or f"Automatic sync turned {'on' if request.get('on') else 'off'}.")
        if result.returncode:
            sys.exit(result.returncode)
    else:
        sys.exit(f"Unknown request: {cmd}")


def serve(args, requests=None, answers=None):
    """Stay running as root for bt-sync-gui, so it asks for a password once.
    Reads one JSON request per line on stdin: {"id", "cmd": "status" | "sync" |
    "configure" | "service", ...}. Answers one JSON line each on stdout:
    {"id", "code", "output"}. Without --write, only "status" is accepted."""
    need_root()
    if answers is None:
        answers = os.fdopen(os.dup(1), "w")
        os.dup2(2, 1)  # anything else that writes to stdout (mount, systemctl) goes to stderr
    for line in requests or sys.stdin:
        try:
            request = json.loads(line)
        except ValueError:
            continue
        out, code = io.StringIO(), 0
        with contextlib.redirect_stdout(out):
            try:
                handle(request, args)
            except SystemExit as e:
                if isinstance(e.code, str):
                    print(e.code)
                code = e.code if isinstance(e.code, int) else (1 if e.code else 0)
            except Exception as e:  # keep serving; report it to the GUI
                print(f"ERROR: {e}")
                code = 1
        append_log(f"gui: {request.get('cmd')}", out.getvalue())
        answers.write(json.dumps({"id": request.get("id"), "code": code, "output": out.getvalue()}) + "\n")
        answers.flush()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", nargs="?", choices=["status", "sync", "configure", "serve"],
                   help="leave out for the menu; configure saves --partition; "
                        "serve is the helper bt-sync-gui talks to")
    p.add_argument("--partition", help="Windows partition, e.g. UUID=... (mounted when needed)")
    p.add_argument("--hive", help="path of the Windows SYSTEM hive, instead of --partition")
    p.add_argument("--resolve", choices=["newest", "windows", "linux"],
                   help="settle conflicts this way instead of only recording them")
    p.add_argument("--only", action="append", metavar="MAC", help="limit to this device (repeatable)")
    p.add_argument("--dry-run", action="store_true", help="show what would change, write nothing")
    p.add_argument("--irk-as-is", action="store_true",
                   help="copy the IRK without reversing byte order (try if an LE device "
                        "connects in one OS but not after an address change)")
    p.add_argument("--write", action="store_true", help="serve: also accept requests that change things")
    args = p.parse_args()
    title = " ".join(sys.argv[1:])
    if args.command == "status":
        with logged(title):
            run_sync(args, apply=False)
    elif args.command == "sync":
        with logged(title):
            run_sync(args)
    elif args.command == "configure":
        need_root()
        if not args.partition:
            sys.exit("configure needs --partition UUID=...")
        with logged(title):
            write_conf(args.partition)
            print(f"Saved in {CONF}.")
    elif args.command == "serve":
        serve(args)
    elif sys.stdin.isatty():
        menu(args)
    else:
        p.print_help()


if __name__ == "__main__":
    main()
