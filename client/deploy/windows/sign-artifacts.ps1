# Signs Windows executables and MSI installers with Authenticode (SHA-256 + RFC 3161 timestamp).
#
# Reads the base64-encoded PFX certificate from $env:ZORVA_AUTHENTICODE_PFX_BASE64 and its
# password from $env:ZORVA_AUTHENTICODE_PFX_PASSWORD. When the certificate secret is unset,
# exits cleanly without modifying any files so GitHub keyless attestations remain active.
param(
    [Parameter(Mandatory)][string[]]$Paths,
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($env:ZORVA_AUTHENTICODE_PFX_BASE64)) {
    Write-Host 'ZORVA_AUTHENTICODE_PFX_BASE64 is not configured; skipping Authenticode signing.'
    exit 0
}
if ([string]::IsNullOrWhiteSpace($env:ZORVA_AUTHENTICODE_PFX_PASSWORD)) {
    throw 'ZORVA_AUTHENTICODE_PFX_PASSWORD is required when ZORVA_AUTHENTICODE_PFX_BASE64 is set.'
}

$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
if (-not $signtool) {
    $kitRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    $found = Get-ChildItem -Path $kitRoot -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -like '*\x64\signtool.exe' } |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if (-not $found) { throw 'signtool.exe was not found in PATH or Windows Kits.' }
    $signtoolPath = $found.FullName
} else {
    $signtoolPath = $signtool.Source
}

$pfxPath = Join-Path ([System.IO.Path]::GetTempPath()) ("zorva-sign-" + [Guid]::NewGuid().ToString('N') + '.pfx')
try {
    [System.IO.File]::WriteAllBytes($pfxPath, [Convert]::FromBase64String($env:ZORVA_AUTHENTICODE_PFX_BASE64))
    foreach ($file in $Paths) {
        if (-not (Test-Path $file)) { throw "Cannot sign missing file: $file" }
        & $signtoolPath sign /fd SHA256 /f $pfxPath /p $env:ZORVA_AUTHENTICODE_PFX_PASSWORD /tr $TimestampUrl /td SHA256 $file
        if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for $file with exit code $LASTEXITCODE" }
        & $signtoolPath verify /pa $file
        if ($LASTEXITCODE -ne 0) { throw "signtool verify failed for $file with exit code $LASTEXITCODE" }
    }
} finally {
    if (Test-Path $pfxPath) {
        Remove-Item -LiteralPath $pfxPath -Force -ErrorAction SilentlyContinue
    }
}
