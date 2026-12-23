<#
.SYNOPSIS
    Устанавливает / удаляет Windows-службу RoadShieldCoreService (Named Pipes IPC).

.DESCRIPTION
    Требует прав администратора. Бинарник берётся из desktop/src-tauri/target/release/roadshield-core-service.exe
    или из пути -BinaryPath. Служба запускается автоматически (start= auto) и слушает \\.\pipe\RoadShieldCore.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install-core-service.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install-core-service.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = "",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$serviceName = "RoadShieldCoreService"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Error "Требуются права администратора: запустите PowerShell от имени администратора."
}

if ($Uninstall) {
    $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Status -ne "Stopped") { Stop-Service -Name $serviceName -Force }
        sc.exe delete $serviceName | Out-Null
        Write-Host "[ok] Служба $serviceName удалена" -ForegroundColor Green
    } else {
        Write-Host "[skip] Служба $serviceName не установлена"
    }
    return
}

if (-not $BinaryPath) {
    $root = Split-Path -Parent $PSScriptRoot
    $candidates = @(
        (Join-Path $PSScriptRoot "roadshield-core-service.exe"),
        (Join-Path $root "desktop\src-tauri\target\release\roadshield-core-service.exe"),
        (Join-Path $root "roadshield-core-service.exe")
    )
    $BinaryPath = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $BinaryPath -or -not (Test-Path $BinaryPath)) {
    Write-Error "Не найден roadshield-core-service.exe (соберите: cd desktop\src-tauri; cargo build --release --bin roadshield-core-service)"
}
$resolved = (Resolve-Path $BinaryPath).Path

$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") { Stop-Service -Name $serviceName -Force }
    sc.exe config $serviceName binPath= "`"$resolved`"" | Out-Null
} else {
    sc.exe create $serviceName binPath= "`"$resolved`"" start= auto DisplayName= "RoadShield Core Service" | Out-Null
}
sc.exe description $serviceName "RoadShield Local-First VPN companion IPC service (Named Pipes)" | Out-Null
Start-Service -Name $serviceName
$svc = Get-Service -Name $serviceName
Write-Host "[ok] Служба $($svc.Name): $($svc.Status) (binPath=$resolved)" -ForegroundColor Green
