<#
.SYNOPSIS
    Скачивает sidecar-бинарники для RoadShield Desktop (sing-box.exe с AmneziaWG и wintun.dll).

.DESCRIPTION
    - sing-box.exe: релиз sing-box-ext-build (сборка SagerNet/sing-box с тегом with_awg), проверка SHA-256 по SHA256SUMS.
    - wintun.dll: официальный архив wintun-0.14.1.zip (bin/amd64/wintun.dll).
    - Правила .srs копируются из app/src/main/assets/rules в desktop/src-tauri/binaries/rules.
    Файлы кладутся в desktop/src-tauri/binaries/ (каталог в .gitignore; бинарники не коммитятся).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\fetch-desktop-binaries.ps1
#>
[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $root "desktop\src-tauri\binaries"
New-Item -ItemType Directory -Force -Path $dest | Out-Null

$singBoxUrl = "https://github.com/sing-box-ext-build/sing-box-ext-build/releases/download/latest/sing-box-windows-amd64.exe"
$sumsUrl = "https://github.com/sing-box-ext-build/sing-box-ext-build/releases/download/latest/SHA256SUMS"
$wintunUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
# Pinned hashes (reviewed): update together after verifying a new upstream release.
$PinnedSingBoxSha256 = "0f1c55f13ca5b0e69c6a499612c6af343a7730f65ce2dcb92cb435e6548830b6"
$PinnedWintunSha256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
$usqueUrl = "https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_windows_amd64.zip"
$PinnedUsqueZipSha256 = "0d0f9d9083386a3e73922839d9ade8bcdd1347d12534a5b944e1850865484dd3"
$PinnedUsqueExeSha256 = "e4e2dad55da5527b40a726d7baa22684ceb389f25ad25a1987052b04703e59ff"

function Download-File {
    param([string]$Uri, [string]$OutFile)
    Write-Host "[download] $Uri" -ForegroundColor Cyan
    Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing -TimeoutSec 300
}

$singBoxExe = Join-Path $dest "sing-box.exe"
if ($Force -or -not (Test-Path $singBoxExe)) {
    $sumsPath = Join-Path $env:TEMP "roadshield-singbox-SHA256SUMS.txt"
    Download-File -Uri $sumsUrl -OutFile $sumsPath
    $exePath = Join-Path $dest "sing-box-download.exe"
    Download-File -Uri $singBoxUrl -OutFile $exePath
    $sums = Get-Content $sumsPath -Raw
    $expected = $null
    foreach ($line in ($sums -split "`n")) {
        $parts = ($line.Trim() -split "\s+")
        if ($parts.Length -ge 2 -and $parts[1] -match "windows-amd64") {
            $expected = $parts[0].ToLower()
        }
    }
    if (-not $expected) { throw "Не удалось найти SHA-256 для windows-amd64 в SHA256SUMS" }
    $actual = (Get-FileHash $exePath -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected) {
        Remove-Item $exePath -Force -ErrorAction SilentlyContinue
        throw "SHA-256 sing-box.exe не совпал: ожидалось $expected, получено $actual"
    }
    if (($expected -ne $PinnedSingBoxSha256) -or ($actual -ne $PinnedSingBoxSha256)) {
        Remove-Item $exePath -Force -ErrorAction SilentlyContinue
        throw "sing-box.exe не совпадает с закреплённым SHA-256 $PinnedSingBoxSha256 (получено $actual); проверьте обновление вручную"
    }
    Move-Item -Force $exePath $singBoxExe
    Remove-Item $sumsPath -Force -ErrorAction SilentlyContinue
    Write-Host "[ok] sing-box.exe проверен по SHA-256 ($actual)" -ForegroundColor Green
} else {
    $existingHash = (Get-FileHash $singBoxExe -Algorithm SHA256).Hash.ToLower()
    if ($existingHash -ne $PinnedSingBoxSha256) {
        throw "Существующий sing-box.exe не совпадает с закреплённым SHA-256 $PinnedSingBoxSha256 (получено $existingHash)"
    }
    Write-Host "[skip] sing-box.exe уже существует (используйте -Force для обновления)"
}

$tripleExe = Join-Path $dest "sing-box-x86_64-pc-windows-msvc.exe"
if (Test-Path $singBoxExe) {
    Copy-Item $singBoxExe $tripleExe -Force
}

$wintunDll = Join-Path $dest "wintun.dll"
if ($Force -or -not (Test-Path $wintunDll)) {
    $installed = $false
    try {
        $zipPath = Join-Path $env:TEMP "roadshield-wintun.zip"
        $extractDir = Join-Path $env:TEMP "roadshield-wintun-extract"
        Download-File -Uri $wintunUrl -OutFile $zipPath
        if (Test-Path $extractDir) { Remove-Item -Recurse -Force $extractDir }
        Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
        $found = Get-ChildItem -Path $extractDir -Recurse -Filter "wintun.dll" | Where-Object { $_.FullName -match "\\amd64\\" } | Select-Object -First 1
        if (-not $found) { throw "wintun.dll (amd64) не найден в архиве" }
        Copy-Item $found.FullName $wintunDll -Force
        Remove-Item -Force $zipPath -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force $extractDir -ErrorAction SilentlyContinue
        $installed = $true
    } catch {
        Write-Warning "wintun.net недоступен ($($_.Exception.Message)), использую GitHub-зеркало wintun 0.14.1 amd64"
    }
    if (-not $installed) {
        $mirrorUrl = "https://raw.githubusercontent.com/galaxnet-cc/wintun-reinstall/HEAD/wintun/bin/amd64/wintun.dll"
        Download-File -Uri $mirrorUrl -OutFile $wintunDll
        $size = (Get-Item $wintunDll).Length
        if ($size -ne 427552) { throw "Неожиданный размер wintun.dll: $size (ожидалось 427552)" }
    }
    $wintunHash = (Get-FileHash $wintunDll -Algorithm SHA256).Hash.ToLower()
    if ($wintunHash -ne $PinnedWintunSha256) {
        Remove-Item $wintunDll -Force -ErrorAction SilentlyContinue
        throw "SHA-256 wintun.dll не совпал с закреплённым $PinnedWintunSha256 (получено $wintunHash)"
    }
    Write-Host "[ok] wintun.dll установлен (SHA-256 $wintunHash)" -ForegroundColor Green
} else {
    $existingWintunHash = (Get-FileHash $wintunDll -Algorithm SHA256).Hash.ToLower()
    if ($existingWintunHash -ne $PinnedWintunSha256) {
        throw "Существующий wintun.dll не совпадает с закреплённым SHA-256 $PinnedWintunSha256 (получено $existingWintunHash)"
    }
    Write-Host "[skip] wintun.dll уже существует"
}

$usqueExe = Join-Path $dest "usque.exe"
if ($Force -or -not (Test-Path $usqueExe)) {
    $zipPath = Join-Path $env:TEMP "roadshield-usque.zip"
    $extractDir = Join-Path $env:TEMP "roadshield-usque-extract"
    Download-File -Uri $usqueUrl -OutFile $zipPath
    $zipHash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()
    if ($zipHash -ne $PinnedUsqueZipSha256) {
        Remove-Item $zipPath -Force -ErrorAction SilentlyContinue
        throw "SHA-256 usque zip не совпал с закреплённым $PinnedUsqueZipSha256 (получено $zipHash)"
    }
    if (Test-Path $extractDir) { Remove-Item -Recurse -Force $extractDir }
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
    $found = Get-ChildItem -Path $extractDir -Recurse -Filter "usque.exe" | Select-Object -First 1
    if (-not $found) {
        Remove-Item -Force $zipPath -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force $extractDir -ErrorAction SilentlyContinue
        throw "usque.exe не найден в архиве usque_5.0.0_windows_amd64.zip"
    }
    Copy-Item $found.FullName $usqueExe -Force
    Remove-Item -Force $zipPath -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $extractDir -ErrorAction SilentlyContinue
    $usqueHash = (Get-FileHash $usqueExe -Algorithm SHA256).Hash.ToLower()
    if ($usqueHash -ne $PinnedUsqueExeSha256) {
        Remove-Item $usqueExe -Force -ErrorAction SilentlyContinue
        throw "SHA-256 usque.exe не совпал с закреплённым $PinnedUsqueExeSha256 (получено $usqueHash)"
    }
    Write-Host "[ok] usque.exe проверен по SHA-256 ($usqueHash)" -ForegroundColor Green
} else {
    $existingUsqueHash = (Get-FileHash $usqueExe -Algorithm SHA256).Hash.ToLower()
    if ($existingUsqueHash -ne $PinnedUsqueExeSha256) {
        throw "Существующий usque.exe не совпадает с закреплённым SHA-256 $PinnedUsqueExeSha256 (получено $existingUsqueHash)"
    }
    Write-Host "[skip] usque.exe уже существует (используйте -Force для обновления)"
}

$rulesSource = Join-Path $root "app\src\main\assets\rules"
$rulesDest = Join-Path $dest "rules"
if (Test-Path $rulesSource) {
    New-Item -ItemType Directory -Force -Path $rulesDest | Out-Null
    Copy-Item (Join-Path $rulesSource "*.srs") $rulesDest -Force
    Write-Host "[ok] правила .srs скопированы в $rulesDest" -ForegroundColor Green
}

Get-ChildItem $dest | Select-Object Name, Length | Format-Table -AutoSize
