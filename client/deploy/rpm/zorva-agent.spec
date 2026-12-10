Name:           zorva-agent
Version:        %{zorva_version}
Release:        1%{?dist}
Summary:        Zorva device management and endpoint protection agent
License:        MIT OR Apache-2.0
URL:            https://github.com/OpenHATOS/zorva
BuildRequires:  systemd-rpm-macros
Requires:       polkit
Requires:       policycoreutils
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
install -D -m 0755 "%{zorva_binaries}/mdm-serviced" "%{buildroot}%{_bindir}/mdm-serviced"
install -D -m 0755 "%{zorva_binaries}/zorva-cli" "%{buildroot}%{_bindir}/zorva-cli"
ln -s zorva-cli "%{buildroot}%{_bindir}/mdm"
install -D -m 0755 "%{zorva_binaries}/mdm-gui" "%{buildroot}%{_bindir}/mdm-gui"
install -D -m 0644 "%{zorva_workspace}/deploy/desktop/org.openhatos.zorva.desktop" \
    "%{buildroot}%{_datadir}/applications/org.openhatos.zorva.desktop"
install -D -m 0644 "%{zorva_workspace}/deploy/systemd/mdm-serviced.service" \
    "%{buildroot}%{_unitdir}/mdm-serviced.service"
install -D -m 0644 "%{zorva_workspace}/deploy/polkit/org.openhatos.mdm.policy" \
    "%{buildroot}%{_datadir}/polkit-1/actions/org.openhatos.mdm.policy"
install -D -m 0644 "%{zorva_workspace}/LICENSE-MIT" "%{buildroot}%{_licensedir}/%{name}/LICENSE-MIT"
install -D -m 0644 "%{zorva_workspace}/deploy/tmpfiles/zorva-resolved.conf" \
    "%{buildroot}%{_prefix}/lib/tmpfiles.d/zorva-resolved.conf"
install -D -m 0644 "%{zorva_workspace}/LICENSE-APACHE" "%{buildroot}%{_licensedir}/%{name}/LICENSE-APACHE"

%post
/usr/bin/systemd-tmpfiles --create %{_prefix}/lib/tmpfiles.d/zorva-resolved.conf || :
%systemd_post mdm-serviced.service

%preun
%systemd_preun mdm-serviced.service

%postun
%systemd_postun_with_restart mdm-serviced.service

%files
%license %{_licensedir}/%{name}/LICENSE-MIT
%license %{_licensedir}/%{name}/LICENSE-APACHE
%{_bindir}/mdm-serviced
%{_bindir}/mdm
%{_bindir}/zorva-cli
%{_bindir}/mdm-gui
%{_datadir}/applications/org.openhatos.zorva.desktop
%{_unitdir}/mdm-serviced.service
%{_prefix}/lib/tmpfiles.d/zorva-resolved.conf
%{_datadir}/polkit-1/actions/org.openhatos.mdm.policy
