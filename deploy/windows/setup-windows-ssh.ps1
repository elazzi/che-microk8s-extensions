# SPDX-License-Identifier: EPL-2.0
<#
.SYNOPSIS
    Onboards a Windows developer laptop for direct Native VS Code Remote-SSH
    to an Eclipse Che workspace running on Ubuntu MicroK8s (routable IPv4).

.DESCRIPTION
    1. Verifies Windows built-in OpenSSH (ssh.exe) and che-ssh-auth.exe.
    2. Authenticates with Azure Entra ID and obtains a short-lived (8h) OpenSSH
       user certificate from che-ssh-ca.
    3. Writes an idempotent managed SSH host entry (`Host che.<Workspace>`) into
       %USERPROFILE%\.ssh\config.
    4. Prints the `vscode://vscode-remote/ssh-remote+...` deep link and
       optionally opens Native Windows VS Code directly into the workspace.

.EXAMPLE
    .\setup-windows-ssh.ps1 `
        -Workspace java-api-dev `
        -HostName 10.220.42.17 `
        -CaUrl https://che.corp.example.com/ssh-ca `
        -EntraTenantId 00000000-0000-0000-0000-000000000000 `
        -EntraClientId 11111111-1111-1111-1111-111111111111 `
        -OpenVSCode
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Workspace,

    [Parameter(Mandatory = $true)]
    [string]$HostName,

    [Parameter(Mandatory = $true)]
    [string]$CaUrl,

    [Parameter(Mandatory = $false)]
    [string]$EntraTenantId = $env:AZURE_TENANT_ID,

    [Parameter(Mandatory = $false)]
    [string]$EntraClientId = $env:CHE_ENTRA_CLIENT_ID,

    [Parameter(Mandatory = $false)]
    [string]$TokenEnv = "ENTRA_ID_TOKEN",

    [Parameter(Mandatory = $false)]
    [int]$Port = 2222,

    [Parameter(Mandatory = $false)]
    [string]$User = "dev",

    [Parameter(Mandatory = $false)]
    [string]$Folder = "/projects",

    [Parameter(Mandatory = $false)]
    [string]$AuthBinary = "che-ssh-auth.exe",

    [Parameter(Mandatory = $false)]
    [switch]$OpenVSCode
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Resolve-Binary {
    param([string]$Name)
    $cmd = Get-Command -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $cmd) {
        throw "Required binary '$Name' was not found in PATH. Install it or pass -AuthBinary <path>."
    }
    return $cmd.Source
}

Write-Host "[1/4] Verifying Windows OpenSSH and che-ssh-auth.exe..." -ForegroundColor Cyan
$sshExe = Resolve-Binary -Name "ssh.exe"
$authExe = Resolve-Binary -Name $AuthBinary
Write-Host "  ssh.exe:          $sshExe"
Write-Host "  che-ssh-auth.exe: $authExe"

Write-Host "[2/4] Requesting short-lived OpenSSH certificate from $CaUrl..." -ForegroundColor Cyan
$loginArgs = @("login", "--ca-url", $CaUrl)

if (-not [string]::IsNullOrWhiteSpace((Get-Item -Path "Env:$TokenEnv" -ErrorAction SilentlyContinue).Value)) {
    $loginArgs += @("--token-env", $TokenEnv)
}
elseif (-not [string]::IsNullOrWhiteSpace($EntraTenantId) -and -not [string]::IsNullOrWhiteSpace($EntraClientId)) {
    $loginArgs += @("--entra-tenant", $EntraTenantId, "--entra-client-id", $EntraClientId)
}
else {
    throw "Provide either environment variable '$TokenEnv' (Entra ID JWT) or both -EntraTenantId and -EntraClientId for Entra device-code login."
}

& $authExe @loginArgs
if ($LASTEXITCODE -ne 0) {
    throw "che-ssh-auth login failed with exit code $LASTEXITCODE."
}

Write-Host "[3/4] Updating %USERPROFILE%\.ssh\config for Host che.$Workspace..." -ForegroundColor Cyan
& $authExe config-ssh `
    --workspace $Workspace `
    --host $HostName `
    --port $Port `
    --user $User
if ($LASTEXITCODE -ne 0) {
    throw "che-ssh-auth config-ssh failed with exit code $LASTEXITCODE."
}

Write-Host "[4/4] Generating Native Windows VS Code Remote-SSH URI..." -ForegroundColor Cyan
$vscodeUri = (& $authExe uri --workspace $Workspace --host $HostName --port $Port --folder $Folder).Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($vscodeUri)) {
    throw "Failed to generate VS Code Remote-SSH URI."
}

Write-Host ""
Write-Host "Workspace ready!" -ForegroundColor Green
Write-Host "  Direct SSH:     ssh che.$Workspace"
Write-Host "  VS Code URI:    $vscodeUri"
Write-Host ""

if ($OpenVSCode) {
    $codeCmd = Get-Command -Name "code" -ErrorAction SilentlyContinue
    if ($null -ne $codeCmd) {
        Write-Host "Launching Native Windows VS Code..." -ForegroundColor Cyan
        Start-Process -FilePath $vscodeUri
    }
    else {
        Write-Warning "VS Code ('code') was not found in PATH; attempting OS URI launch..."
        Start-Process -FilePath $vscodeUri
    }
}
