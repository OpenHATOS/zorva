# Generates a multi-file winget package manifest (schema 1.6.0) for Zorva Device Agent.
param(
    [Parameter(Mandatory)][string]$SemVer,
    [Parameter(Mandatory)][string]$Tag,
    [Parameter(Mandatory)][string]$X64MsiPath,
    [string]$Arm64MsiPath = '',
    [Parameter(Mandatory)][string]$OutDir
)
$ErrorActionPreference = 'Stop'

if ($SemVer -notmatch '^\d+\.\d+\.\d+$') { throw "SemVer must be x.y.z: $SemVer" }
if (-not (Test-Path $X64MsiPath)) { throw "Missing x64 MSI: $X64MsiPath" }

$x64Hash = (Get-FileHash -Path $X64MsiPath -Algorithm SHA256).Hash.ToUpperInvariant()
$x64Name = Split-Path -Leaf $X64MsiPath
$baseUrl = "https://github.com/OpenHATOS/zorva/releases/download/$Tag"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$versionYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.version.1.6.0.schema.json
PackageIdentifier: OpenHATOS.Zorva
PackageVersion: $SemVer
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
"@

$installers = @"
  - Architecture: x64
    InstallerUrl: $baseUrl/$x64Name
    InstallerSha256: $x64Hash
"@

if (-not [string]::IsNullOrWhiteSpace($Arm64MsiPath) -and (Test-Path $Arm64MsiPath)) {
    $arm64Hash = (Get-FileHash -Path $Arm64MsiPath -Algorithm SHA256).Hash.ToUpperInvariant()
    $arm64Name = Split-Path -Leaf $Arm64MsiPath
    $installers += @"

  - Architecture: arm64
    InstallerUrl: $baseUrl/$arm64Name
    InstallerSha256: $arm64Hash
"@
}

$installerYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.installer.1.6.0.schema.json
PackageIdentifier: OpenHATOS.Zorva
PackageVersion: $SemVer
InstallerType: wix
Scope: machine
UpgradeBehavior: install
Installers:
$installers
ManifestType: installer
ManifestVersion: 1.6.0
"@

$localeYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.defaultLocale.1.6.0.schema.json
PackageIdentifier: OpenHATOS.Zorva
PackageVersion: $SemVer
PackageLocale: en-US
Publisher: OpenHATOS
PublisherUrl: https://github.com/OpenHATOS/zorva
PackageName: Zorva Device Agent
License: MIT OR Apache-2.0
ShortDescription: Open-source device management, compliance and endpoint protection agent.
ManifestType: defaultLocale
ManifestVersion: 1.6.0
"@

Set-Content -Path (Join-Path $OutDir 'OpenHATOS.Zorva.yaml') -Value $versionYaml -Encoding utf8
Set-Content -Path (Join-Path $OutDir 'OpenHATOS.Zorva.installer.yaml') -Value $installerYaml -Encoding utf8
Set-Content -Path (Join-Path $OutDir 'OpenHATOS.Zorva.locale.en-US.yaml') -Value $localeYaml -Encoding utf8
Write-Output "Generated winget manifests in $OutDir"
