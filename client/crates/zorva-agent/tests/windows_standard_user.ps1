# Run only in the disposable Windows service job, while the service is active.
param([Parameter(Mandatory)][string]$Cli)
$ErrorActionPreference = 'Stop'
if ($env:ZORVA_WINDOWS_SERVICE_TEST -ne 'dedicated-elevated-runner' -or $env:GITHUB_ACTIONS -ne 'true') {
    throw 'Requires the dedicated Windows CI runner'
}

# Use a separate, non-administrative Windows logon to exercise the actual CLI.
$name = 'ZorvaTest' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$password = ConvertTo-SecureString ('Aa1!' + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
$user = New-LocalUser -Name $name -Password $password -AccountExpires (Get-Date).AddHours(1)
try {
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if ($user.SID.Value -notin (Get-LocalGroupMember -Group $users).SID.Value) {
        Add-LocalGroupMember -Group $users -Member $user
    }
    $credential = [PSCredential]::new("$env:COMPUTERNAME\$name", $password)
    $process = Start-Process -FilePath $Cli -ArgumentList 'status','--json' -Credential $credential -WorkingDirectory $env:SystemRoot -PassThru
    # Windows PowerShell needs the process handle open to retain the exit code.
    $null = $process.Handle
    if (-not $process.WaitForExit(30000)) {
        $process.Kill()
        throw 'Standard user status request timed out'
    }
    if ($process.ExitCode -ne 0) {
        throw "Standard user status request failed with exit code $($process.ExitCode)"
    }
} finally {
    Remove-LocalUser -SID $user.SID
    $password.Dispose()
}
