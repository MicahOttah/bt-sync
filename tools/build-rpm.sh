#!/bin/sh
# Build the bt-sync RPM from the working tree into .tmp/rpmbuild (no root needed).
# Needs: rpm-build, python3-devel, python3-hivex, systemd-rpm-macros, desktop-file-utils.
# The results (bt-sync and bt-sync-gui) are in .tmp/rpmbuild/RPMS/noarch/.
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n 's/^Version: *//p' packaging/bt-sync.spec)
top="$(pwd)/.tmp/rpmbuild"
mkdir -p "$top/SOURCES" "$top/tmp"
tar --exclude=__pycache__ --transform "s,^,bt-sync-$version/," \
    -czf "$top/SOURCES/bt-sync-$version.tar.gz" \
    bt-sync.py bt-sync-gui.py btsync tests packaging README.md LICENSE
rpmbuild --define "_topdir $top" --define "_tmppath $top/tmp" -ba packaging/bt-sync.spec "$@"
