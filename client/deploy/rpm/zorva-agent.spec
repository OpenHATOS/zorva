Name:           zorva-agent
Version:        %{zorva_version}
Release:        12%{?dist}
Summary:        Zorva device management and endpoint protection agent
License:        MIT OR Apache-2.0
URL:            https://github.com/OpenHATOS/zorva
BuildRequires:  systemd-rpm-macros
Requires:       polkit
Requires:       policycoreutils
Requires:       tar
# Iced loads these display libraries at runtime.
Requires:       libX11-xcb%{?_isa}
Requires:       libXcursor%{?_isa}
Requires:       libXi%{?_isa}
Requires:       libwayland-client%{?_isa}
Requires:       libxkbcommon-x11%{?_isa}
Recommends:     wireguard-tools
Recommends:     iproute
Recommends:     nftables
Recommends:     btrfs-progs
%{?systemd_requires}

%description
The Zorva Linux agent provides local device policy and endpoint protection.
It can also enrol with a Zorva management server. This package includes the
agent, desktop app, command-line interface, systemd unit and Polkit policy.

%install
install -d -m 0700 "%{buildroot}%{_sysconfdir}/zorva"
install -D -m 0755 "%{zorva_binaries}/zorvad" "%{buildroot}%{_bindir}/zorvad"
ln -s zorvad "%{buildroot}%{_bindir}/mdm-serviced"
install -D -m 0755 "%{zorva_workspace}/deploy/libexec/zorva-migrate-state" \
    "%{buildroot}%{_libexecdir}/zorva-migrate-state"
install -D -m 0755 "%{zorva_binaries}/zorva-cli" "%{buildroot}%{_bindir}/zorva-cli"
ln -s zorva-cli "%{buildroot}%{_bindir}/mdm"
install -D -m 0755 "%{zorva_binaries}/zorva" "%{buildroot}%{_bindir}/zorva"
ln -s zorva "%{buildroot}%{_bindir}/mdm-gui"
install -D -m 0644 "%{zorva_workspace}/deploy/desktop/org.openhatos.zorva.desktop" \
    "%{buildroot}%{_datadir}/applications/org.openhatos.zorva.desktop"
install -D -m 0644 "%{zorva_workspace}/deploy/desktop/org.openhatos.zorva.notifier.desktop" \
    "%{buildroot}%{_sysconfdir}/xdg/autostart/org.openhatos.zorva.notifier.desktop"
install -D -m 0644 "%{zorva_workspace}/deploy/systemd/zorvad.service" \
    "%{buildroot}%{_unitdir}/zorvad.service"
install -D -m 0644 "%{zorva_workspace}/deploy/systemd/zorva-advisory-refresh.service" \
    "%{buildroot}%{_unitdir}/zorva-advisory-refresh.service"
install -D -m 0644 "%{zorva_workspace}/deploy/systemd/zorva-advisory-refresh.timer" \
    "%{buildroot}%{_unitdir}/zorva-advisory-refresh.timer"
install -D -m 0644 "%{zorva_workspace}/deploy/systemd/zorva-user-flatpak.service" \
    "%{buildroot}%{_userunitdir}/zorva-user-flatpak.service"
install -D -m 0644 "%{zorva_workspace}/deploy/systemd/zorva-user-flatpak.timer" \
    "%{buildroot}%{_userunitdir}/zorva-user-flatpak.timer"
install -d "%{buildroot}%{_userunitdir}/timers.target.wants"
ln -s ../zorva-user-flatpak.timer "%{buildroot}%{_userunitdir}/timers.target.wants/zorva-user-flatpak.timer"
ln -s zorvad.service "%{buildroot}%{_unitdir}/mdm-serviced.service"
install -D -m 0644 "%{zorva_workspace}/deploy/polkit/org.openhatos.zorva.policy" \
    "%{buildroot}%{_datadir}/polkit-1/actions/org.openhatos.zorva.policy"
install -D -m 0644 "%{zorva_workspace}/LICENSE-MIT" "%{buildroot}%{_licensedir}/%{name}/LICENSE-MIT"
install -D -m 0644 "%{zorva_workspace}/deploy/tmpfiles/zorva-resolved.conf" \
    "%{buildroot}%{_prefix}/lib/tmpfiles.d/zorva-resolved.conf"
install -D -m 0644 "%{zorva_workspace}/LICENSE-APACHE" "%{buildroot}%{_licensedir}/%{name}/LICENSE-APACHE"

%post
/usr/bin/systemd-tmpfiles --create %{_prefix}/lib/tmpfiles.d/zorva-resolved.conf || :
%systemd_post zorvad.service

# Replace the vendor enablement link created by the 0.1.0-1 package.
legacy_link=%{_sysconfdir}/systemd/system/multi-user.target.wants/mdm-serviced.service
if [ "$1" -gt 1 ] &&
    [ "$(readlink -- "$legacy_link")" = "%{_unitdir}/mdm-serviced.service" ]; then
    if systemctl --no-reload enable zorvad.service; then
        rm -f -- "$legacy_link"
    fi
fi

%preun
%systemd_preun zorvad.service
%systemd_preun zorva-advisory-refresh.timer

%postun
%systemd_postun_with_restart zorvad.service
%systemd_postun zorva-advisory-refresh.timer

%files
%dir %attr(0700,root,root) %{_sysconfdir}/zorva
%license %{_licensedir}/%{name}/LICENSE-MIT
%license %{_licensedir}/%{name}/LICENSE-APACHE
%{_bindir}/mdm-serviced
%{_bindir}/zorvad
%{_libexecdir}/zorva-migrate-state
%{_bindir}/mdm
%{_bindir}/zorva-cli
%{_bindir}/zorva
%{_bindir}/mdm-gui
%{_datadir}/applications/org.openhatos.zorva.desktop
%config(noreplace) %{_sysconfdir}/xdg/autostart/org.openhatos.zorva.notifier.desktop
%{_unitdir}/mdm-serviced.service
%{_unitdir}/zorvad.service
%{_unitdir}/zorva-advisory-refresh.service
%{_unitdir}/zorva-advisory-refresh.timer
%{_userunitdir}/zorva-user-flatpak.service
%{_userunitdir}/zorva-user-flatpak.timer
%{_userunitdir}/timers.target.wants/zorva-user-flatpak.timer
%{_prefix}/lib/tmpfiles.d/zorva-resolved.conf
%{_datadir}/polkit-1/actions/org.openhatos.zorva.policy
