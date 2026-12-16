Name:           zorva-server
Version:        %{zorva_version}
Release:        2%{?dist}
Summary:        Self-hosted Zorva management server
License:        AGPL-3.0-only
URL:            https://github.com/OpenHATOS/zorva
BuildRequires:  systemd-rpm-macros
%{?systemd_requires}

%description
The Zorva management API enrols devices, distributes policy, and receives
compliance and endpoint protection reports. The package includes the
administrator console and systemd units for the API and optional WireGuard
relay. The API uses a separately configured PostgreSQL database and TLS
credentials.

%install
install -D -m 0755 "%{zorva_binaries}/zorva-server" "%{buildroot}%{_bindir}/zorva-server"
ln -s zorva-server "%{buildroot}%{_bindir}/mdm-api"
install -D -m 0755 "%{zorva_binaries}/zorva-relay" "%{buildroot}%{_bindir}/zorva-relay"
ln -s zorva-relay "%{buildroot}%{_bindir}/mdm-relay"
install -D -m 0644 "%{zorva_workspace}/deploy/systemd/mdm-api.service" \
    "%{buildroot}%{_unitdir}/mdm-api.service"
install -D -m 0644 "%{zorva_workspace}/deploy/systemd/mdm-relay.service" \
    "%{buildroot}%{_unitdir}/mdm-relay.service"
install -D -m 0644 "%{zorva_workspace}/deploy/systemd/mdm-api-wireguard.conf" \
    "%{buildroot}%{_docdir}/%{name}/examples/mdm-api-wireguard.conf"
install -D -m 0644 "%{zorva_workspace}/LICENSE" "%{buildroot}%{_licensedir}/%{name}/LICENSE"
install -d -m 0700 "%{buildroot}%{_sysconfdir}/zorva"
install -d -m 0755 "%{buildroot}%{_datadir}/zorva/console"
cp -R "%{zorva_console}/." "%{buildroot}%{_datadir}/zorva/console/"

%post
%systemd_post mdm-api.service

%preun
%systemd_preun mdm-api.service mdm-relay.service

%postun
%systemd_postun_with_restart mdm-api.service mdm-relay.service

%files
%license %{_licensedir}/%{name}/LICENSE
%dir %attr(0700,root,root) %{_sysconfdir}/zorva
%{_bindir}/zorva-server
%{_bindir}/mdm-api
%{_bindir}/zorva-relay
%{_bindir}/mdm-relay
%{_unitdir}/mdm-api.service
%{_unitdir}/mdm-relay.service
%{_docdir}/%{name}/examples/mdm-api-wireguard.conf
%{_datadir}/zorva/console
