Name:           bt-sync
Version:        0.2.0
Release:        1%{?dist}
Summary:        Share Bluetooth pairing keys between Fedora and Windows on a dual-boot PC
License:        GPL-3.0-or-later
URL:            https://github.com/MicahOttah/bt-sync
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  desktop-file-utils
BuildRequires:  python3-devel
BuildRequires:  python3-hivex
BuildRequires:  systemd-rpm-macros
Requires:       bluez
Requires:       ntfs-3g
Requires:       polkit
Requires:       python3-hivex
Requires:       util-linux
%{?systemd_requires}

%description
Keeps Bluetooth devices paired in both Fedora and Windows on a dual-boot PC by
copying the pairing keys between BlueZ and the Windows registry (SYSTEM hive),
which it reads and writes directly. Run bt-sync for a menu; bt-sync.service can
sync at every boot and shutdown. Needs a Windows partition that is not
BitLocker-encrypted, and Windows Fast Startup turned off.

%package gui
Summary:        Tray icon and window for bt-sync
Requires:       %{name} = %{version}-%{release}
Requires:       python3-pyside6

%description gui
A Qt tray icon and window for bt-sync: device list, conflict choices, sync
button, and switches for the automatic sync service and starting at login.

%prep
%autosetup

%build
# Nothing to build: plain Python.

%install
install -Dpm 0755 bt-sync.py %{buildroot}%{_bindir}/bt-sync
install -Dpm 0755 bt-sync-gui.py %{buildroot}%{_bindir}/bt-sync-gui
%py3_shebang_fix %{buildroot}%{_bindir}/bt-sync %{buildroot}%{_bindir}/bt-sync-gui
mkdir -p %{buildroot}%{python3_sitelib}
cp -pr btsync %{buildroot}%{python3_sitelib}/
install -Dpm 0644 packaging/bt-sync.service %{buildroot}%{_unitdir}/bt-sync.service
install -Dpm 0644 packaging/bt-sync.conf %{buildroot}%{_sysconfdir}/bt-sync.conf
install -Dpm 0644 packaging/io.github.micahottah.bt-sync.policy \
    %{buildroot}%{_datadir}/polkit-1/actions/io.github.micahottah.bt-sync.policy
install -Dpm 0644 btsync/bt-sync.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/bt-sync.svg
desktop-file-install --dir=%{buildroot}%{_datadir}/applications \
    packaging/io.github.micahottah.bt-sync.desktop
install -dm 0755 %{buildroot}%{_sharedstatedir}/bt-sync
install -Dpm 0644 /dev/null %{buildroot}%{_localstatedir}/log/bt-sync.log

%check
%{python3} -m unittest discover -s tests

%post
%systemd_post bt-sync.service

%preun
%systemd_preun bt-sync.service

%postun
# No restart on upgrade: restarting would run a sync.
%systemd_postun bt-sync.service

%files
%license LICENSE
%doc README.md
%{_bindir}/bt-sync
%{python3_sitelib}/btsync/
%exclude %{python3_sitelib}/btsync/gui.py
%exclude %{python3_sitelib}/btsync/__pycache__/gui.*
%{_unitdir}/bt-sync.service
%{_datadir}/polkit-1/actions/io.github.micahottah.bt-sync.policy
%config(noreplace) %{_sysconfdir}/bt-sync.conf
# 0755: the GUI reads status.json here; state.json and pending.json are 0600.
%dir %attr(0755,root,root) %{_sharedstatedir}/bt-sync
%ghost %attr(0644,root,root) %{_localstatedir}/log/bt-sync.log

%files gui
%{_bindir}/bt-sync-gui
%{python3_sitelib}/btsync/gui.py
%{python3_sitelib}/btsync/__pycache__/gui.*
%{_datadir}/applications/io.github.micahottah.bt-sync.desktop
%{_datadir}/icons/hicolor/scalable/apps/bt-sync.svg

%changelog
* Fri Dec 18 2026 MicahOttah <7369081+MicahOttah@users.noreply.github.com> - 0.2.0-1
- Match LE devices paired under different addresses by Device ID (PnP ID) and move the BlueZ entry to the Windows address
- Create missing LinkKey, LTK and IRK sections on import; in_sync no longer treats a missing section as in sync
- Write only the LTK sections BlueZ reads; Secure Connections updates both roles
- Read Windows device names; own solid icon for the window, tray and desktop entry
* Fri Dec 11 2026 MicahOttah <7369081+MicahOttah@users.noreply.github.com> - 0.1.0-1
- First package
