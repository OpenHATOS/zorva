---
title: Trust a private HTTPS certificate for a pilot
description: Give only the Zorva Windows service the certificate authority for a private HTTPS manager, with a protected PEM file and no change to Windows trust stores.
sidebar:
  order: 7
---

Use this guide when your pilot manager uses an HTTPS certificate from a private certificate authority (CA).
The Windows agent then needs that CA to reach the manager.

This guide changes only the `ZorvaAgent` service. It does not change Windows trust.

The Windows 11 Pro pilot used a private HTTPS CA and a service environment entry.
The manager also has a device CA. Check its fingerprint separately in the enrolment review.

## What this setup does and does not do

- The agent adds the CA to its own HTTPS client for the manager. Other programs still use the normal Windows trust.
- The agent still requires HTTPS. It does not accept plain HTTP or disable certificate checks.
- The certificate must match the manager host name or IP address in the manager URL.
- This setup does not import the CA into any Windows certificate store.
- This setup does not change the hosts file, browser settings or the trusted root list.

## Before you start

- Install the Windows agent. See [Install, repair and remove the Windows agent](/zorva/admin/windows-installer/).
- Get the PEM file of the private CA that signed the manager certificate. Use a copy from the server operator, not from an email attachment.
- The PEM file must contain one `BEGIN CERTIFICATE` block. It must not contain a private key.
- Check the SHA-256 fingerprint of the CA certificate on a trusted computer. Compare it with the value from the server operator, sent by another channel.

```sh
openssl x509 -noout -subject -fingerprint -sha256 -in pilot-ca.pem
```

## 1. Put the PEM file in the protected folder

The folder `%ProgramData%\Zorva` allows access only to SYSTEM, Administrators and the `LocalService` account.
Put the PEM file in that folder. Do not put it in a shared or user folder.

1. Open an administrator Command Prompt.
2. Copy the PEM file to `%ProgramData%\Zorva\pilot-ca.pem`.
3. Run `icacls "%ProgramData%\Zorva\pilot-ca.pem"`.
4. Check that the list shows no entry for Users or Authenticated Users.

## 2. Add the CA path to the service

Use administrator PowerShell. The script keeps the other entries and stops if the service already has a CA path.
Do not set this value as a machine-wide environment variable.

```powershell
$ErrorActionPreference = 'Stop'
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\ZorvaAgent'
$ca = Join-Path $env:ProgramData 'Zorva\pilot-ca.pem'
if (!(Test-Path -LiteralPath $ca -PathType Leaf)) { throw 'Missing CA file' }
$old = Get-ItemProperty -LiteralPath $key
if ($old.PSObject.Properties['Environment']) {
    if ((Get-Item -LiteralPath $key).GetValueKind('Environment') -ne 'MultiString') {
        throw 'Check the service environment type'
    }
    if ($old.Environment -match '^ZORVA_TLS_CA_PATH=') { throw 'CA path already set' }
    $entries = @($old.Environment) + "ZORVA_TLS_CA_PATH=$ca"
    Set-ItemProperty -LiteralPath $key -Name Environment -Value $entries
} else {
    New-ItemProperty -LiteralPath $key -Name Environment -PropertyType MultiString `
        -Value @("ZORVA_TLS_CA_PATH=$ca") | Out-Null
}
Restart-Service ZorvaAgent
Get-Service ZorvaAgent
```

Check that the service state is `Running`. If the service cannot start, undo the change.

## 3. Check the connection

1. In Command Prompt, run `"%ProgramFiles%\Zorva\zorva-cli.exe" status`.
2. Start the enrolment steps in [Enrol a Windows computer](/zorva/admin/windows-enrolment/).
3. If the review shows the manager host, the CA step has reached the manager.
4. If the manager cannot be reached, check the certificate host name and the manager URL.

Do not enrol a computer if the certificate does not match the manager host name.

## Remove the pilot setup

Keep the CA while the computer needs it to reach the manager.

1. In Registry Editor, open `Environment` under `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\ZorvaAgent`.
2. Remove only the line that starts with `ZORVA_TLS_CA_PATH=`. Keep the other lines.
3. If no other lines remain, delete the `Environment` value.
4. In administrator PowerShell, run `Restart-Service ZorvaAgent`.
5. Delete `%ProgramData%\Zorva\pilot-ca.pem`.

The steps above do not change any Windows trust store, so there is nothing to remove from one.
