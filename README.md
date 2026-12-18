# bt-sync

Keep Bluetooth devices paired in both Fedora and Windows on a dual-boot PC.

Pair a device in one OS and the other one loses it, because the device only
remembers one key per adapter. bt-sync copies the keys between BlueZ and the
Windows registry so both OSes use the same one. Works with classic and LE
devices, including LE devices that change address.

Made to ease the move from Windows to Linux and to help out fellow
dual-booters.

Everything runs on Fedora. Nothing gets installed on Windows.

## Requirements

- Windows on NTFS, not BitLocker-encrypted
- Windows Fast Startup off (Windows updates like to turn it back on)
- `python3-hivex` and `ntfs-3g`

## Adding a device

bt-sync can't create pairings, only match up existing ones. So, once per device:

1. Pair it in Fedora.
2. Reboot and pair it in Windows too. Fedora loses it for now, that's fine.
   Don't remove it from Fedora.
3. Back in Fedora, sync and keep the Windows key (always keep the side you
   paired last). If the device took a new Bluetooth address when Windows
   paired it, its Fedora entry is matched by the device ID both sides store
   and moved to the Windows address.

## Usage

Run `bt-sync` and pick from the menu. First run asks which partition is
Windows.

```
  1) Show status (changes nothing)
  2) Sync now (asks you about conflicts)
  3) Preview a sync (changes nothing)
  4) Change the Windows partition
  5) Automatic sync at boot and shutdown: off
  q) Quit
```

If only one side changed since the last sync, it copies that side over. If
both changed, it asks which to keep.

Prefer clicking? `bt-sync-gui` (from the `bt-sync-gui` package) puts an icon in
the tray that turns into a warning when something needs you. It asks for your
password once to read, and once more the first time you change something.

For scripts: `bt-sync status`, `bt-sync sync [--resolve newest|windows|linux]`.
`bt-sync --help` lists the rest.

Backups go to `/root/` before anything is changed. Every run is logged to
`/var/log/bt-sync.log` (no keys in there, just what changed).

## Development

```
python3 -m unittest discover -s tests
tools/build-rpm.sh
```

## Disclaimer

This thing edits the Windows registry behind Windows' back, then does the
same to Fedora so nobody feels left out. It takes backups and refuses to
touch Windows when it's only pretending to be off, but that's all the promise
you get.

If your mouse forgets you, your earbuds run off with the neighbour's fridge,
or Windows stops speaking to you, that's on you. You ran it. Nobody here is
responsible for what breaks.

Check `/root/` for the backups before you panic.

## License

GPL-3.0-or-later. No warranty, see [LICENSE](LICENSE).

## Credits

- [spxak1/weywot: bt_dualboot.md](https://github.com/spxak1/weywot/blob/main/guides/bt_dualboot.md)
- [ArchWiki: Bluetooth, Dual boot pairing](https://wiki.archlinux.org/title/Bluetooth#Dual_boot_pairing)
- [x2es/bt-dualboot](https://github.com/x2es/bt-dualboot)
