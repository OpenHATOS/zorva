# Builds the Zorva Device Agent MSI with the pinned WiX Toolset CLI.
#
# Run on Windows after `cargo build --release --locked --target x86_64-pc-windows-msvc
# -p zorva-agent -p zorva-cli`. The release workflow and the CI job both call this script,
# so the tested MSI is built by the same code as the released MSI.
param(
    [Parameter(Mandatory)][string]$SemVer,
    [Parameter(Mandatory)][string]$BinDir,
    [Parameter(Mandatory)][string]$OutDir,
    [ValidateSet('x64', 'arm64')][string]$Arch = 'x64',
    [switch]$TestFailure
)
$ErrorActionPreference = 'Stop'

if ($SemVer -notmatch '^\d+\.\d+\.\d+$') { throw "SemVer must be x.y.z: $SemVer" }
foreach ($exe in 'zorvad.exe', 'zorva-cli.exe') {
    $binary = Join-Path $BinDir $exe
    if (-not (Test-Path $binary)) { throw "missing $exe in $BinDir" }
    # Offline PCs may have no Visual C++ Redistributable.
    $imports = & llvm-readobj --coff-imports $binary
    if ($LASTEXITCODE -ne 0 -or -not ($imports -match 'Name: .*\.dll')) {
        throw "Cannot check runtime imports of $exe"
    }
    if ($imports -match 'Name: (VCRUNTIME|MSVCP|CONCRT)\d+.*\.dll') {
        throw "$exe requires an external Visual C++ runtime"
    }
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$productVersion = $SemVer
$license = Join-Path $OutDir 'license.rtf'
$mit = Get-Content (Join-Path $PSScriptRoot '../../LICENSE-MIT') -Raw
$rtf = '{\rtf1\ansi Zorva is available under MIT or Apache-2.0.\par ' + ($mit -replace '\r?\n', '\par ') + '}'
Set-Content $license $rtf -Encoding ascii
$suffix = if ($TestFailure) { '-test-failing' } else { '' }
$output = Join-Path $OutDir "zorva-device-agent-$SemVer-$Arch$suffix.msi"
$source = Join-Path $PSScriptRoot 'zorva.wxs'

$arguments = @(
    'build', '-arch', $Arch,
    '-ext', 'WixToolset.UI.wixext/5.0.2',
    '-d', "ProductVersion=$productVersion",
    '-d', "BinDir=$BinDir",
    '-o', $output,
    '-d', "LicenseFile=$license"
)
if ($TestFailure) { $arguments += @('-d', 'ZorvaTestFailure=1') }

& wix @arguments $source
if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }
Write-Output $output
