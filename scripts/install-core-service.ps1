<#
.SYNOPSIS
    Устанавливает / удаляет Windows-службу RoadShieldCoreService (Named Pipes IPC).

.DESCRIPTION
    Требует прав администратора (кроме -VerifyOnly). Копирует roadshield-core-service.exe
    и обязательные рядом лежащие sing-box.exe, wintun.dll, rules\*.srs в защищённый
    каталог Program Files, выставляет ACL (SYSTEM/Administrators — полный доступ,
    Users — только чтение/запуск), регистрирует службу от LocalSystem с аргументом
    --allowed-sid (SID текущего пользователя) и запускает её.
    Служба слушает \\.\pipe\RoadShieldCore.

.PARAMETER VerifyOnly
    Только проверка без прав администратора и без изменений в системе: находит
    roadshield-core-service.exe, проверяет SHA-256 (при -ExpectedSha256) и наличие
    обязательных зависимостей (sing-box.exe, wintun.dll, rules\*.srs) рядом с ним.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install-core-service.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install-core-service.ps1 -ExpectedSha256 <hex>
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install-core-service.ps1 -Uninstall
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install-core-service.ps1 -VerifyOnly
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = "",
    [string]$InstallDir = (Join-Path $env:ProgramFiles "RoadShieldCore"),
    [string]$ExpectedSha256 = "",
    [switch]$Uninstall,
    [switch]$VerifyOnly
)

$ErrorActionPreference = "Stop"
$serviceName = "RoadShieldCoreService"
if (-not $VerifyOnly) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
    if (-not $isAdmin) {
        Write-Error "Требуются права администратора: запустите PowerShell от имени администратора."
    }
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

function Resolve-ServiceSource {
    param(
        [string]$RequestedPath,
        [string]$ExpectedHash
    )
    if (-not $RequestedPath) {
        $root = Split-Path -Parent $PSScriptRoot
        $cwd = (Get-Location).Path
        $parentCwd = Split-Path -Parent $cwd
        $candidates = @(
            (Join-Path $PSScriptRoot "roadshield-core-service.exe"),
            (Join-Path $root "roadshield-core-service.exe"),
            (Join-Path $root "desktop\src-tauri\target\release\roadshield-core-service.exe"),
            (Join-Path $root "desktop\src-tauri\target\debug\roadshield-core-service.exe"),
            (Join-Path $root "desktop\src-tauri\binaries\roadshield-core-service.exe"),
            (Join-Path $root "target\release\roadshield-core-service.exe"),
            (Join-Path $root "target\debug\roadshield-core-service.exe"),
            (Join-Path $root "binaries\roadshield-core-service.exe"),
            (Join-Path $cwd "roadshield-core-service.exe"),
            (Join-Path $parentCwd "roadshield-core-service.exe")
        )
        $RequestedPath = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    }
    if (-not $RequestedPath -or -not (Test-Path -LiteralPath $RequestedPath -PathType Leaf)) {
        Write-Error "Не найден roadshield-core-service.exe (соберите: cd desktop\src-tauri; cargo build --release -p roadshield-core-service, либо укажите -BinaryPath)"
    }
    $sourceExe = (Resolve-Path -LiteralPath $RequestedPath).Path
    $actualSha = (Get-FileHash -LiteralPath $sourceExe -Algorithm SHA256).Hash.ToLower()
    if ($ExpectedHash -and ($actualSha -ne $ExpectedHash.Trim().ToLower())) {
        Write-Error "SHA-256 roadshield-core-service.exe не совпал: ожидалось $($ExpectedHash.Trim().ToLower()), получено $actualSha"
    }
    return [pscustomobject]@{
        Exe = $sourceExe
        Dir = (Split-Path -Parent $sourceExe)
        Sha256 = $actualSha
    }
}

function Get-MissingDependencies {
    param([string]$Directory)
    $missing = @()
    foreach ($file in @("sing-box.exe", "wintun.dll")) {
        if (-not (Test-Path -LiteralPath (Join-Path $Directory $file) -PathType Leaf)) {
            $missing += $file
        }
    }
    $rulesDir = Join-Path $Directory "rules"
    if (-not (Test-Path -LiteralPath $rulesDir -PathType Container)) {
        $missing += "rules (каталог отсутствует)"
    } else {
        $srs = @(Get-ChildItem -LiteralPath $rulesDir -Filter "*.srs" -File -ErrorAction SilentlyContinue)
        if ($srs.Count -eq 0) {
            $missing += "rules\*.srs (нет ни одного файла *.srs)"
        }
    }
    return $missing
}

if ($VerifyOnly) {
    $source = Resolve-ServiceSource -RequestedPath $BinaryPath -ExpectedHash $ExpectedSha256
    Write-Host "[info] SHA-256 roadshield-core-service.exe: $($source.Sha256)"
    $missing = @(Get-MissingDependencies -Directory $source.Dir)
    if ($missing.Count -gt 0) {
        Write-Error ("VerifyOnly: рядом с $($source.Exe) отсутствуют обязательные зависимости: " + ($missing -join ", "))
    }
    $srsCount = @(Get-ChildItem -LiteralPath (Join-Path $source.Dir "rules") -Filter "*.srs" -File).Count
    Write-Host "[ok] VerifyOnly: $($source.Exe); зависимости на месте (sing-box.exe, wintun.dll, rules\*.srs = $srsCount)" -ForegroundColor Green
    return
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

$source = Resolve-ServiceSource -RequestedPath $BinaryPath -ExpectedHash $ExpectedSha256
Write-Host "[info] SHA-256 roadshield-core-service.exe: $($source.Sha256)"
$sourceExe = $source.Exe
$sourceDir = $source.Dir
$missingSource = @(Get-MissingDependencies -Directory $sourceDir)
if ($missingSource.Count -gt 0) {
    Write-Error ("Рядом с $sourceExe отсутствуют обязательные зависимости: " + ($missingSource -join ", ") + ". Установка прервана до изменения системы.")
}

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
Copy-Item -LiteralPath $sourceExe -Destination $destExe -Force
foreach ($dependency in @("sing-box.exe", "wintun.dll")) {
    Copy-Item -LiteralPath (Join-Path $sourceDir $dependency) -Destination (Join-Path $InstallDir $dependency) -Force
}
$sourceRules = Join-Path $sourceDir "rules"
$destRules = Join-Path $InstallDir "rules"
if (Test-Path -LiteralPath $destRules) {
    Remove-Item -LiteralPath $destRules -Recurse -Force
}
Copy-Item -LiteralPath $sourceRules -Destination $destRules -Recurse -Force
$missingInstalled = @(Get-MissingDependencies -Directory $InstallDir)
if (-not (Test-Path -LiteralPath $destExe -PathType Leaf)) {
    $missingInstalled = @("roadshield-core-service.exe") + $missingInstalled
}
if ($missingInstalled.Count -gt 0) {
    Write-Error ("После копирования в $InstallDir отсутствуют: " + ($missingInstalled -join ", "))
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
