# Lifecycle test for the Zorva Device Agent MSI on a disposable, elevated Windows host.
#
# Runs install, repair, upgrade, a failed upgrade with rollback, and removal with msiexec,
# and checks the result each time: the service, the sign-in Run value, the protected data
# folder, the installed version, and the identity and policy files that must survive.
# It changes the machine, so run it only on a disposable runner.
param(
    [Parameter(Mandatory)][string]$V1Msi,
    [Parameter(Mandatory)][string]$V1Version,
    [Parameter(Mandatory)][string]$V2Msi,
    [Parameter(Mandatory)][string]$V2Version,
    [Parameter(Mandatory)][string]$FailingMsi,
    [Parameter(Mandatory)][string]$LogDir
)
$ErrorActionPreference = 'Stop'

$service = 'ZorvaAgent'
$runKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
$runValue = 'ZorvaDeviceStatus'
$installDir = Join-Path $env:ProgramFiles 'Zorva'
$dataDir = Join-Path $env:ProgramData 'Zorva'
$identity = Join-Path $dataDir 'device-identity.cred'
$policy = Join-Path $dataDir 'agent-policy.json'
$state = Join-Path $dataDir 'state.json'
$report = Join-Path $dataDir 'queued-report.fixture'
$cli = Join-Path $installDir 'zorva-cli.exe'
$uninstallKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall'
$ERROR_SUCCESS_REBOOT = 3010

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "ASSERT FAILED: $Message" }
    Write-Output "ok: $Message"
}

function Invoke-Msiexec([string[]]$Arguments, [string]$Label) {
    $log = Join-Path $LogDir "$Label.log"
    Write-Host "Starting MSI step $Label"
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $env:SystemRoot 'System32/msiexec.exe'
    $start.UseShellExecute = $false
    foreach ($argument in ($Arguments + @('/qn', '/norestart', '/l*v!', $log))) {
        $start.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($start)
    if (-not $process.WaitForExit(180000)) {
        throw "MSI step $Label did not finish within three minutes. See $log"
    }
    Write-Host "MSI step $Label returned $($process.ExitCode)"
    return $process.ExitCode
}

function Get-InstalledVersion {
    $entry = Get-ChildItem $uninstallKey | Get-ItemProperty |
        Where-Object { $_.DisplayName -eq 'Zorva Device Agent' } | Select-Object -First 1
    if ($null -eq $entry) { return $null }
    return $entry.DisplayVersion
}

function Wait-ServiceRunning {
    $deadline = (Get-Date).AddSeconds(60)
    do {
        $state = (Get-Service -Name $service -ErrorAction SilentlyContinue).Status
        if ($state -eq 'Running') { return }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)
    throw "service $service did not reach Running (last state: $state)"
}

function Assert-ServiceContract {
    $config = (& sc.exe qc $service) -join "`n"
    Assert-True ($config -match 'AUTO_START') 'service starts automatically'
    Assert-True ($config -match 'NT AUTHORITY\\LocalService') 'service runs as LocalService'
    Assert-True ($config -match '--service') 'service passes --service'
    Wait-ServiceRunning
    Assert-True $true 'service is running'
}

function Assert-SignInRegistered {
    $value = (Get-ItemProperty -Path $runKey -Name $runValue -ErrorAction SilentlyContinue).$runValue
    Assert-True ([bool]$value -and $value.EndsWith('--sign-in')) 'sign-in Run value is registered'
}

function Assert-ProtectedDataFolder {
    Assert-True (Test-Path $dataDir) 'data folder exists'
    $acl = Get-Acl -Path $dataDir
    Assert-True $acl.AreAccessRulesProtected 'data folder does not inherit ACEs from ProgramData'
    $principals = $acl.Access | ForEach-Object { $_.IdentityReference.Value }
    Assert-True (-not ($principals -contains 'BUILTIN\Users')) 'Users have no access to the data folder'
    Assert-True (-not ($principals -contains 'Everyone')) 'Everyone has no access to the data folder'
}

function Assert-RetainedData {
    Assert-True ((Get-Content $state -Raw | ConvertFrom-Json).device_id -eq $deviceId) 'same device ID'
    foreach ($path in $hashes.Keys) {
        Assert-True ((Get-FileHash $path).Hash -eq $hashes[$path]) "unchanged $(Split-Path $path -Leaf)"
    }
    if (Test-Path $cli) {
        $status = & $cli status --json | ConvertFrom-Json
        Assert-True ($status.settings.items.name -contains 'ci.msi') 'service reads retained local policy'
    }
}

if ($env:GITHUB_ACTIONS -ne 'true' -or $env:ZORVA_RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Use a disposable GitHub-hosted runner'
}
if ((Test-Path $dataDir) -or (Test-Path $installDir) -or (Get-Service $service -ErrorAction SilentlyContinue) -or
    (Get-InstalledVersion) -or (Get-ItemProperty $runKey -Name $runValue -ErrorAction SilentlyContinue)) {
    throw 'Refusing to modify an existing installation'
}

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

# 1. Unattended install of version 1. Install runs the protected-folder step before the service starts.
$code = Invoke-Msiexec @('/i', $V1Msi) 'install-v1'
Assert-True ($code -eq 0) "install of $V1Version exits 0 (got $code)"
Assert-True ((Get-InstalledVersion) -eq $V1Version) "version $V1Version is installed"
Assert-ServiceContract
Assert-SignInRegistered
Assert-ProtectedDataFolder

# 2. Save the real identity and a policy, plus a fixture for queued report data.
Stop-Service $service
$deviceId = (Get-Content $state -Raw | ConvertFrom-Json).device_id
Assert-True ([bool]$deviceId) 'service created a persistent device ID'
Set-Content $policy '{"policies":{"ci.msi":"local"}}' -NoNewline
Set-Content $report '{"pending":true}' -NoNewline
$hashes = @{}
foreach ($path in $identity, $policy, $report) { $hashes[$path] = (Get-FileHash $path).Hash }
Remove-Item $cli
Remove-ItemProperty $runKey -Name $runValue

$code = Invoke-Msiexec @('/famus', $V1Msi) 'repair-v1'
Assert-True ($code -eq 0 -or $code -eq $ERROR_SUCCESS_REBOOT) "repair exits successfully (got $code)"
Assert-ServiceContract
Assert-SignInRegistered
Assert-ProtectedDataFolder
Assert-RetainedData

# 3. Upgrade to version 2. The identity and policy file must survive.
$code = Invoke-Msiexec @('/i', $V2Msi) 'upgrade-v2'
Assert-True ($code -eq 0 -or $code -eq $ERROR_SUCCESS_REBOOT) "upgrade to $V2Version exits successfully (got $code)"
Assert-True ((Get-InstalledVersion) -eq $V2Version) "version $V2Version is installed"
Assert-ServiceContract
Assert-SignInRegistered
Assert-ProtectedDataFolder
Assert-RetainedData

# 4. Failed upgrade. The test-only action fails after the files change. Windows Installer must roll back.
$code = Invoke-Msiexec @('/i', $FailingMsi) 'upgrade-failing'
Assert-True (Select-String -Path (Join-Path $LogDir 'upgrade-failing.log') -Pattern 'FailUpgradeForTest.*returned actual error code' -Quiet) 'test action caused rollback'
Assert-True ($code -eq 1603) "failing upgrade is refused (got $code)"
Assert-True ((Get-InstalledVersion) -eq $V2Version) "rollback keeps version $V2Version"
Assert-ServiceContract
Assert-SignInRegistered
Assert-ProtectedDataFolder
Assert-RetainedData

# A normal older MSI must also refuse a downgrade.
$code = Invoke-Msiexec @('/i', $V1Msi) 'downgrade'
Assert-True ($code -eq 1603) 'downgrade rejected'
Assert-True ((Get-InstalledVersion) -eq $V2Version) 'downgrade left version intact'
Assert-ServiceContract
Assert-RetainedData

# 5. Removal. The service and the sign-in view go. The data folder and the identity file stay.
$code = Invoke-Msiexec @('/x', $V2Msi) 'uninstall-v2'
Assert-True ($code -eq 0 -or $code -eq $ERROR_SUCCESS_REBOOT) "removal exits successfully (got $code)"
& sc.exe query $service | Out-Null
Assert-True ($LASTEXITCODE -eq 1060) 'service is removed'
Assert-True (-not (Get-ItemProperty -Path $runKey -Name $runValue -ErrorAction SilentlyContinue)) 'sign-in Run value is removed'
Assert-True (-not (Test-Path $installDir)) 'program folder is removed'
Assert-True ($null -eq (Get-InstalledVersion)) 'product is no longer registered'
Assert-True (Test-Path $dataDir) 'data folder is kept after removal'
Assert-RetainedData

# The hosted runner is discarded with the retained files.
Write-Output 'MSI lifecycle test passed.'
exit 0
