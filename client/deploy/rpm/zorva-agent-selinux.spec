Name:           zorva-agent-selinux
Version:        %{zorva_version}
%{!?zorva_release:%global zorva_release 2}
Release:        %{zorva_release}%{?dist}
Summary:        Optional SELinux policy for the Zorva device agent
License:        MIT OR Apache-2.0
URL:            https://github.com/OpenHATOS/zorva
BuildArch:      noarch
BuildRequires:  make
BuildRequires:  selinux-policy-devel
Requires:       zorva-agent = %{version}
Requires:       selinux-policy-targeted
Recommends:     audit
Requires(posttrans): policycoreutils
Requires(postun): policycoreutils
Requires(posttrans): systemd
Requires(postun): systemd
%{selinux_requires_min}

%description
This optional Fedora package installs the targeted SELinux module for zorvad.

%build
cp "%{zorva_workspace}"/deploy/selinux/mdm_serviced.* .
make -f %{_datadir}/selinux/devel/Makefile mdm_serviced.pp

%install
install -D -m 0644 mdm_serviced.pp "%{buildroot}%{_datadir}/selinux/packages/targeted/mdm_serviced.pp"
install -D -m 0644 "%{zorva_workspace}/LICENSE-MIT" "%{buildroot}%{_licensedir}/%{name}/LICENSE-MIT"
install -D -m 0644 "%{zorva_workspace}/LICENSE-APACHE" "%{buildroot}%{_licensedir}/%{name}/LICENSE-APACHE"

%post
%selinux_modules_install -s targeted %{_datadir}/selinux/packages/targeted/mdm_serviced.pp

%posttrans
if /usr/sbin/selinuxenabled; then
    /usr/sbin/restorecon -Ri /usr/bin/zorvad /usr/bin/btrfs /usr/bin/pkcheck /usr/bin/wg /usr/bin/firewall-cmd /usr/bin/ausearch \
        /etc/zorva /etc/mdm-service /var/lib/zorva /var/lib/mdm-service /run/zorva /run/mdm-serviced \
        /run/systemd/resolved.conf.d/80-zorva.conf /run/systemd/resolved.conf.d/.80-zorva.conf.new || :
    /usr/bin/systemctl try-restart zorvad.service || :
fi

%postun
%selinux_modules_uninstall -s targeted mdm_serviced
if [ "$1" -eq 0 ] && /usr/sbin/selinuxenabled; then
    /usr/sbin/restorecon -Ri /usr/bin/zorvad /usr/bin/btrfs /usr/bin/pkcheck /usr/bin/wg /usr/bin/firewall-cmd /usr/bin/ausearch \
        /etc/zorva /etc/mdm-service /var/lib/zorva /var/lib/mdm-service /run/zorva /run/mdm-serviced \
        /run/systemd/resolved.conf.d/80-zorva.conf /run/systemd/resolved.conf.d/.80-zorva.conf.new || :
    /usr/bin/systemctl try-restart zorvad.service || :
fi

%files
%license %{_licensedir}/%{name}/LICENSE-MIT
%license %{_licensedir}/%{name}/LICENSE-APACHE
%{_datadir}/selinux/packages/targeted/mdm_serviced.pp
