%{!?commit:%global commit local}
Name:           agy-box-cli
Version:        0.1.0
Release:        1.%{commit}%{?dist}
Summary:        Native Antigravity CLI identity manager
# Owner has not granted a software license. This is a development RPM only.
License:        LicenseRef-NOASSERTION
URL:            https://github.com/Neb963/agy-box-cli
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
BuildRequires:  python3-devel
BuildRequires:  systemd-rpm-macros
Requires:       python3 >= 3.11
Requires:       bash
Requires:       coreutils
Requires:       systemd
Requires:       shadow-utils
Requires:       acl
Requires:       sudo
Requires:       iproute
Requires:       wireguard-tools
Requires:       nftables
Requires:       conntrack-tools
Requires:       redsocks
Requires:       unbound
Requires:       ca-certificates
Requires:       procps-ng
Requires:       dbus-daemon
Requires:       gnome-keyring
Requires:       gcr3
Requires:       libsecret
Requires:       libselinux-utils
Requires:       weston
Requires:       wayland-utils
Requires:       konsole
Requires:       chromium
Requires:       gh
Requires:       git
Requires:       podman
Requires:       passt
Requires:       fuse-overlayfs
Requires:       crun
Requires(post): systemd
Requires(preun): python3
Requires(preun): systemd

%description
Native Fedora management CLI for persistent Antigravity CLI identities.
This development build refuses operations until their implementation is safe.

%prep
%autosetup

%build
# Standard-library Python; no external build or runtime Python packages.

%install
install -d %{buildroot}%{_bindir} %{buildroot}%{python3_sitelib}/agy_box_cli
install -m 0755 bin/agy-box-cli %{buildroot}%{_bindir}/agy-box-cli
install -D -m 0755 bin/agy-box-cli-launch %{buildroot}%{_libexecdir}/agy-box-cli-launch
install -D -m 0755 bin/chromium %{buildroot}%{_libexecdir}/agy-box-cli/bin/chromium
ln -s chromium %{buildroot}%{_libexecdir}/agy-box-cli/bin/chromium-browser
install -D -m 0644 packaging/agy-box-cli.1 %{buildroot}%{_mandir}/man1/agy-box-cli.1
install -m 0644 agy_box_cli/*.py %{buildroot}%{python3_sitelib}/agy_box_cli/
install -d -m 0700 %{buildroot}%{_sysconfdir}/agy-box-cli/boxes
install -d -m 0700 %{buildroot}%{_localstatedir}/lib/agy-box-cli
install -D -m 0644 packaging/agy-box-cli.tmpfiles %{buildroot}%{_tmpfilesdir}/agy-box-cli.conf
install -D -m 0644 packaging/agy-box-cli-guard.service %{buildroot}%{_unitdir}/agy-box-cli-guard.service
install -d %{buildroot}%{_unitdir}/multi-user.target.wants
ln -s ../agy-box-cli-guard.service %{buildroot}%{_unitdir}/multi-user.target.wants/agy-box-cli-guard.service

%post
%tmpfiles_create agy-box-cli.conf

%preun
# Upgrades do not retire an installation. Final erase must complete safe
# teardown while the installed implementation and dependencies still exist.
if [ "$1" -eq 0 ]; then
    /usr/bin/python3 -I -m agy_box_cli.lifecycle uninstall || exit $?
fi

%files
%doc README.md
%{_bindir}/agy-box-cli
%{_libexecdir}/agy-box-cli-launch
%{_libexecdir}/agy-box-cli/
%{_mandir}/man1/agy-box-cli.1*
%{python3_sitelib}/agy_box_cli/
%dir %attr(0700,root,root) %{_sysconfdir}/agy-box-cli
%dir %attr(0700,root,root) %{_sysconfdir}/agy-box-cli/boxes
%dir %attr(0700,root,root) %{_localstatedir}/lib/agy-box-cli
%{_tmpfilesdir}/agy-box-cli.conf
%{_unitdir}/agy-box-cli-guard.service
%{_unitdir}/multi-user.target.wants/agy-box-cli-guard.service
