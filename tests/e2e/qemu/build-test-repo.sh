#!/usr/bin/env bash
# Runs INSIDE the QEMU Server VM to generate a deterministic synthetic RPM repository
# with a security advisory (FEDORA-TEST-2026-0001 / CVE-2026-00001) for E2E testing.
set -euo pipefail

REPO_DIR="${1:-/srv/hatos-test-repo}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$REPO_DIR" "$WORK_DIR/rpmbuild"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

build_pkg() {
    local version="$1"
    cat > "$WORK_DIR/rpmbuild/SPECS/hatos-test-pkg.spec" <<EOF
Name:           hatos-test-pkg
Version:        ${version}
Release:        1.fc45
Summary:        Synthetic OpenHATOS MDM E2E test package
License:        MIT
BuildArch:      noarch

%description
Synthetic package used to verify OpenHATOS MDM DNF security advisory tracking.

%install
mkdir -p %{buildroot}/usr/share/hatos-test-pkg
echo "${version}" > %{buildroot}/usr/share/hatos-test-pkg/version.txt

%files
/usr/share/hatos-test-pkg/version.txt
EOF
    rpmbuild --define "_topdir $WORK_DIR/rpmbuild" -bb "$WORK_DIR/rpmbuild/SPECS/hatos-test-pkg.spec"
}

build_pkg "1.0.0"
build_pkg "1.0.1"

cp "$WORK_DIR/rpmbuild/RPMS/noarch/hatos-test-pkg-1.0.0-1.fc45.noarch.rpm" "$REPO_DIR/"
cp "$WORK_DIR/rpmbuild/RPMS/noarch/hatos-test-pkg-1.0.1-1.fc45.noarch.rpm" "$REPO_DIR/"

createrepo_c "$REPO_DIR"

cat > "$WORK_DIR/updateinfo.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<updates>
  <update from="security@openhatos.org" status="final" type="security" version="2.0">
    <id>FEDORA-TEST-2026-0001</id>
    <title>hatos-test-pkg-1.0.1-1.fc45 security update</title>
    <issued date="2026-12-01 00:00:00"/>
    <severity>Important</severity>
    <rights>OpenHATOS Test Fixture</rights>
    <release>Fedora 45</release>
    <summary>Security fix for hatos-test-pkg</summary>
    <description>Synthetic security advisory fixing CVE-2026-00001 in hatos-test-pkg.</description>
    <references>
      <reference href="https://nvd.nist.gov/vuln/detail/CVE-2026-00001" id="CVE-2026-00001" title="CVE-2026-00001 synthetic test vulnerability" type="cve"/>
    </references>
    <pkglist>
      <collection short="F45">
        <name>Fedora 45</name>
        <package arch="noarch" epoch="0" name="hatos-test-pkg" release="1.fc45" src="hatos-test-pkg-1.0.1-1.fc45.src.rpm" version="1.0.1">
          <filename>hatos-test-pkg-1.0.1-1.fc45.noarch.rpm</filename>
        </package>
      </collection>
    </pkglist>
  </update>
</updates>
EOF

modifyrepo_c --mdtype=updateinfo "$WORK_DIR/updateinfo.xml" "$REPO_DIR/repodata"
echo "Synthetic test repo ready at $REPO_DIR"
