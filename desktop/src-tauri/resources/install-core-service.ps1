<#
.SYNOPSIS
    Устанавливает / удаляет Windows-службу RoadShieldCoreService (Named Pipes IPC).

.DESCRIPTION
    Требует прав администратора. Копирует roadshield-core-service.exe (и рядом лежащие
    sing-box.exe, wintun.dll, rules) в защищённый каталог Program Files, выставляет ACL
    (SYSTEM/Administrators — полный доступ, Users — только чтение/запуск), регистрирует
    службу от LocalSystem с аргументом --allowed-sid (SID текущего пользователя) и запускает её.
    Служба слушает \\.\pipe\RoadShieldCore.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install-core-service.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install-core-service.ps1 -ExpectedSha256 <hex>
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install-core-service.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = "",
    [string]$InstallDir = (Join-Path $env:ProgramFiles "RoadShieldCore"),
    [string]$ExpectedSha256 = "",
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

function Set-ProtectedAcl {
    param([string]$Path)
    & icacls.exe $Path "/setowner" "*S-1-5-18" | Out-Null
    & icacls.exe $Path "/inheritance:r" "/grant:r" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls не смог выставить ACL для $Path" }
}

function Set-PrivateAcl {
    param([string]$Path)
    & icacls.exe $Path "/setowner" "*S-1-5-18" | Out-Null
    & icacls.exe $Path "/inheritance:r" "/grant:r" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls не смог выставить приватный ACL для $Path" }
}

if ($Uninstall) {
    $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Status -ne "Stopped") { Stop-Service -Name $serviceName -Force }
        & sc.exe delete $serviceName | Out-Null
        Write-Host "[ok] Служба $serviceName удалена" -ForegroundColor Green
    } else {
        Write-Host "[skip] Служба $serviceName не установлена"
    }
    if ((Test-Path $InstallDir) -and ($InstallDir -like "$env:ProgramFiles\*")) {
        Remove-Item -Recurse -Force $InstallDir
        Write-Host "[ok] Каталог $InstallDir удалён"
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
    Write-Error "Не найден roadshield-core-service.exe (соберите: cd desktop\src-tauri; cargo build --release -p roadshield-core-service)"
}
$sourceExe = (Resolve-Path $BinaryPath).Path
$sourceDir = Split-Path -Parent $sourceExe
$actualSha = (Get-FileHash $sourceExe -Algorithm SHA256).Hash.ToLower()
if ($ExpectedSha256 -and ($actualSha -ne $ExpectedSha256.Trim().ToLower())) {
    Write-Error "SHA-256 roadshield-core-service.exe не совпал: ожидалось $($ExpectedSha256.Trim().ToLower()), получено $actualSha"
}
Write-Host "[info] SHA-256 roadshield-core-service.exe: $actualSha"

$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") { Stop-Service -Name $serviceName -Force }
    & sc.exe delete $serviceName | Out-Null
    Start-Sleep -Seconds 2
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Set-ProtectedAcl -Path $InstallDir
$dataDir = Join-Path $InstallDir "data"
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
Set-PrivateAcl -Path $dataDir
$destExe = Join-Path $InstallDir "roadshield-core-service.exe"
Copy-Item $sourceExe $destExe -Force
foreach ($dependency in @("sing-box.exe", "wintun.dll")) {
    $candidate = Join-Path $sourceDir $dependency
    if (Test-Path $candidate) {
        Copy-Item $candidate (Join-Path $InstallDir $dependency) -Force
    }
}
$sourceRules = Join-Path $sourceDir "rules"
if (Test-Path $sourceRules) {
    Copy-Item $sourceRules (Join-Path $InstallDir "rules") -Recurse -Force
}
if (-not (Test-Path (Join-Path $InstallDir "sing-box.exe"))) {
    Write-Warning "sing-box.exe не найден рядом с исходным roadshield-core-service.exe — служба не сможет запускать туннель до его добавления в $InstallDir"
}

$allowedSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
$binaryPathName = "`"$destExe`" --allowed-sid $allowedSid"
New-Service -Name $serviceName `
    -BinaryPathName $binaryPathName `
    -DisplayName "RoadShield Core Service" `
    -Description "RoadShield Local-First VPN companion IPC service (Named Pipes)" `
    -StartupType Automatic | Out-Null
Start-Service -Name $serviceName
$svc = Get-Service -Name $serviceName
Write-Host "[ok] Служба $($svc.Name): $($svc.Status) (binPath=$binaryPathName)" -ForegroundColor Green
