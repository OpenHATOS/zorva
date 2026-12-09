Name:           openhatos-mdm
Version:        0.1.0
Release:        1%{?dist}
Summary:        OpenHATOS MDM workstation agent, CLI, and desktop status GUI
License:        MIT OR Apache-2.0
URL:            https://github.com/OpenHATOS/mdm
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo >= 1.88
BuildRequires:  systemd-rpm-macros
Requires:       systemd
Requires:       polkit

%description
OpenHATOS MDM client agent (mdm-serviced), command-line tool (mdm), and desktop
GUI (mdm-gui) with systemd, SELinux, and Polkit policy files for Fedora 45+.

%build
cargo build --release --locked -p mdm-service -p mdm-cli -p mdm-gui

%install
install -D -m 0755 target/release/mdm-serviced %{buildroot}%{_libexecdir}/openhatos-mdm/mdm-serviced
install -D -m 0755 target/release/mdm %{buildroot}%{_bindir}/mdm
install -D -m 0755 target/release/mdm-gui %{buildroot}%{_bindir}/mdm-gui
install -D -m 0644 deploy/systemd/mdm-serviced.service %{buildroot}%{_unitdir}/mdm-serviced.service
install -D -m 0644 deploy/polkit/org.openhatos.mdm.policy %{buildroot}%{_datadir}/polkit-1/actions/org.openhatos.mdm.policy

%post
%systemd_post mdm-serviced.service

%preun
%systemd_preun mdm-serviced.service

%postun
%systemd_postun_with_restart mdm-serviced.service

%files
%license LICENSE
%{_bindir}/mdm
%{_bindir}/mdm-gui
%{_libexecdir}/openhatos-mdm/mdm-serviced
%{_unitdir}/mdm-serviced.service
%{_datadir}/polkit-1/actions/org.openhatos.mdm.policy
