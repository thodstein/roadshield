<#
.SYNOPSIS
    Собирает app/libs/libbox.aar (sing-box v1.15 + AmneziaWG, arm64-v8a) для RoadShield.

.DESCRIPTION
    Требования: Go 1.26+, Android SDK + NDK (ANDROID_NDK_HOME или последний из $ANDROID_HOME\ndk).
    Использует upstream SagerNet/sing-box v1.15.0-alpha.13, AmneziaWG-патчи из
    hb5588973/sing-box-ext-build (0001-amneziawg, 0002-masque-outbound, 0003-xhttp-client) и
    вилку wireguard-go-awg. Сборка: gomobile bind с тегами with_wireguard,with_utls,with_clash_api,with_awg,with_gvisor,with_quic
    и -ldflags "-s -w -checklinkname=0". Результат кладётся в app/libs/libbox.aar.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\build-libbox.ps1
#>
[CmdletBinding()]
param(
    [string]$WorkDir = (Join-Path $env:TEMP "roadshield-libbox-build"),
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$outAar = Join-Path $root "app\libs\libbox.aar"

$env:Path = "C:\Program Files\Go\bin;" + $env:Path
$go = Get-Command go -ErrorAction SilentlyContinue
if (-not $go) { throw "Go не установлен (winget install GoLang.Go)" }
if (-not $env:GOPATH) { $env:GOPATH = Join-Path $env:USERPROFILE "go" }
$env:GOBIN = Join-Path $env:GOPATH "bin"
$env:Path = "$env:GOBIN;" + $env:Path

if (-not $env:ANDROID_HOME) { $env:ANDROID_HOME = Join-Path $env:LOCALAPPDATA "Android\Sdk" }
if (-not $env:ANDROID_NDK_HOME) {
    $ndk = Get-ChildItem (Join-Path $env:ANDROID_HOME "ndk") -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $ndk) { throw "Android NDK не найден (sdkmanager `"ndk;30.0.16248370`")" }
    $env:ANDROID_NDK_HOME = $ndk.FullName
}

if ($Force -and (Test-Path $WorkDir)) { Remove-Item -Recurse -Force $WorkDir }
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

$src = Join-Path $WorkDir "src"
if (-not (Test-Path (Join-Path $src "go.mod"))) {
    git clone --depth 1 --branch v1.15.0-alpha.13 https://github.com/SagerNet/sing-box.git $src
    git clone --depth 1 --branch main https://github.com/hb5588973/wireguard-go-awg.git (Join-Path $src "submodules\wireguard-go")
    $patchDir = Join-Path $WorkDir "patches"
    if (Test-Path $patchDir) { Remove-Item -Recurse -Force $patchDir }
    git clone --depth 1 https://github.com/hb5588973/sing-box-ext-build.git (Join-Path $patchDir "repo")
    Push-Location $src
    try {
        foreach ($name in @("0001-amneziawg.patch", "0002-masque-outbound.patch", "0003-xhttp-client.patch")) {
            git apply (Join-Path $patchDir "repo\patches\$name")
            Write-Host "[patch] $name" -ForegroundColor Cyan
        }
    } finally {
        Pop-Location
    }
    # Go 1.27 linkname check: libbox pidfd helper references os.checkPidfdOnce; the init body is a no-op fallback.
    Set-Content -Path (Join-Path $src "experimental\libbox\pidfd_android.go") -Value "package libbox`n" -Encoding ascii
}

if (-not (Test-Path (Join-Path $env:GOBIN "gomobile.exe"))) {
    go install golang.org/x/mobile/cmd/gomobile@latest
    go install golang.org/x/mobile/cmd/gobind@latest
    & (Join-Path $env:GOBIN "gomobile.exe") init
}
Set-Location $src
go get -tool golang.org/x/mobile/cmd/gobind@latest | Out-Null

$tags = "with_wireguard,with_utls,with_clash_api,with_awg,with_gvisor,with_quic"
$out = Join-Path $WorkDir "libbox.aar"
& (Join-Path $env:GOBIN "gomobile.exe") bind -target=android/arm64 -androidapi 29 -trimpath -tags $tags -ldflags "-s -w -checklinkname=0" -o $out github.com/sagernet/sing-box/experimental/libbox
if ($LASTEXITCODE -ne 0) { throw "gomobile bind failed with exit code $LASTEXITCODE" }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $outAar) | Out-Null
Copy-Item $out $outAar -Force
Write-Host "[ok] libbox.aar собран: $outAar ($([math]::Round((Get-Item $outAar).Length/1MB,2)) МБ)" -ForegroundColor Green
