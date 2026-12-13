%{!?commit:%global commit local}
Name:           agy-box-cli
Version:        0.1.0
Release:        8.%{commit}%{?dist}
Summary:        Native Antigravity CLI identity manager
# Owner has not granted a software license. This is a development RPM only.
License:        LicenseRef-NOASSERTION AND MIT
URL:            https://github.com/Neb963/agy-box-cli
Source0:        %{name}-%{version}.tar.gz
ExclusiveArch:  x86_64
BuildRequires:  gcc
BuildRequires:  redhat-rpm-config
BuildRequires:  pkgconfig(wayland-client)
BuildRequires:  pkgconfig(wayland-scanner)
BuildRequires:  pkgconfig(wayland-protocols)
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
Requires:       python3-dbus
Requires:       gnome-keyring
Requires:       gcr3
# libsecret 0.21.8 fixes the GnuTLS DH shared-secret width mismatch.
# Require at least Fedora's corrected 0.21.8.2 build during upgrades.
Requires:       libsecret(x86-64) >= 0.21.8.2
Requires:       libselinux-utils
Requires:       selinux-policy-targeted
Requires:       policycoreutils
Requires:       nodejs
Requires:       npm
Requires:       python3-pip
Requires:       gcc
Requires:       make
Requires:       gnome-keyring-pam
Requires:       weston
Requires:       wayland-utils
Requires:       wl-clipboard
Requires:       kdialog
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
Release qualification is required before workstation installation.

%prep
%autosetup

%build
# Build against Fedora's native Wayland client library and official XML.
protocol=/usr/share/wayland-protocols/staging/ext-data-control/ext-data-control-v1.xml
wayland-scanner client-header "$protocol" ext-data-control-v1-client-protocol.h
wayland-scanner private-code "$protocol" ext-data-control-v1-protocol.c
%{__cc} %{optflags} -std=c17 -Wall -Wextra -Werror -I. $(pkg-config --cflags wayland-client) \
    -o host-clipboard native/host-clipboard.c ext-data-control-v1-protocol.c \
    %{build_ldflags} $(pkg-config --libs wayland-client)
%{__python3} -c 'import sys, xml.etree.ElementTree as ET; print(ET.parse(sys.argv[1]).getroot().findtext("copyright").strip())' "$protocol" > WAYLAND-PROTOCOL-LICENSE

%install
install -d %{buildroot}%{_bindir} %{buildroot}%{python3_sitelib}/agy_box_cli
install -m 0755 bin/agy-box-cli %{buildroot}%{_bindir}/agy-box-cli
install -D -m 0755 bin/agy-box-cli-launch %{buildroot}%{_libexecdir}/agy-box-cli-launch
install -D -m 0755 bin/chromium %{buildroot}%{_libexecdir}/agy-box-cli/bin/chromium
install -D -m 0755 bin/agy %{buildroot}%{_libexecdir}/agy-box-cli/bin/agy
ln -s chromium %{buildroot}%{_libexecdir}/agy-box-cli/bin/chromium-browser
install -m 0755 host-clipboard %{buildroot}%{_libexecdir}/agy-box-cli/host-clipboard
install -m 0644 packaging/weston.ini packaging/clipboard-from-system.png packaging/clipboard-to-system.png %{buildroot}%{_libexecdir}/agy-box-cli/
install -m 0644 packaging/shell.bashrc %{buildroot}%{_libexecdir}/agy-box-cli/
install -D -m 0644 packaging/agy-box-cli.1 %{buildroot}%{_mandir}/man1/agy-box-cli.1
install -m 0644 agy_box_cli/*.py %{buildroot}%{python3_sitelib}/agy_box_cli/
install -d -m 0700 %{buildroot}%{_sysconfdir}/agy-box-cli/boxes
install -d -m 0700 %{buildroot}%{_localstatedir}/lib/agy-box-cli
install -D -m 0644 packaging/agy_box_cli.cil %{buildroot}%{_datadir}/selinux/packages/targeted/agy_box_cli.cil
install -D -m 0644 packaging/agy-box-cli.tmpfiles %{buildroot}%{_tmpfilesdir}/agy-box-cli.conf
install -D -m 0644 packaging/agy-box-cli-guard.service %{buildroot}%{_unitdir}/agy-box-cli-guard.service
for purpose in shell auth inspect transfer diagnostic keyring bus; do
    install -D -m 0644 packaging/workload-stop.conf \
        "%{buildroot}%{_unitdir}/agy-box-cli-$purpose-.service.d/90-agy-workload-stop.conf"
done
install -d %{buildroot}%{_unitdir}/multi-user.target.wants
ln -s ../agy-box-cli-guard.service %{buildroot}%{_unitdir}/multi-user.target.wants/agy-box-cli-guard.service

%post
%tmpfiles_create agy-box-cli.conf
# Permit only the existing confined native DNS transition with NNP enabled.
# In userspace-only environments update the on-disk policy, not the kernel.
if /usr/sbin/selinuxenabled; then
    /usr/sbin/semodule -s targeted -X 200 -i %{_datadir}/selinux/packages/targeted/agy_box_cli.cil || exit $?
else
    /usr/sbin/semodule -n -s targeted -X 200 -i %{_datadir}/selinux/packages/targeted/agy_box_cli.cil || exit $?
fi

%preun
# Upgrades do not retire an installation. Final erase must complete safe
# teardown while the installed implementation and dependencies still exist.
if [ "$1" -eq 0 ]; then
    /usr/bin/python3 -I -m agy_box_cli.lifecycle uninstall || exit $?
fi

%postun
if [ "$1" -eq 0 ]; then
    if /usr/sbin/selinuxenabled; then
        /usr/sbin/semodule -s targeted -X 200 -r agy_box_cli || exit $?
    else
        /usr/sbin/semodule -n -s targeted -X 200 -r agy_box_cli || exit $?
    fi
fi

%files
%doc README.md
%license WAYLAND-PROTOCOL-LICENSE
%{_datadir}/selinux/packages/targeted/agy_box_cli.cil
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
%{_unitdir}/agy-box-cli-shell-.service.d/
%{_unitdir}/agy-box-cli-auth-.service.d/
%{_unitdir}/agy-box-cli-inspect-.service.d/
%{_unitdir}/agy-box-cli-transfer-.service.d/
%{_unitdir}/agy-box-cli-diagnostic-.service.d/
%{_unitdir}/agy-box-cli-keyring-.service.d/
%{_unitdir}/agy-box-cli-bus-.service.d/
%{_unitdir}/multi-user.target.wants/agy-box-cli-guard.service
