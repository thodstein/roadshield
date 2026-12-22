<#
.SYNOPSIS
    RoadShield — проверка и установка окружения разработки (Windows, без Python).

.DESCRIPTION
    -Check   (по умолчанию) показывает, какие тулчейны установлены и чего не хватает.
    -Install устанавливает недостающие тяжёлые компоненты: Rust (rustup), Go, Android
             command-line tools + SDK (platform-tools, platform android-35, build-tools 35.0.0).
             Требует интернет и явного согласия пользователя; ничего не удаляет.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\setup-dev-env.ps1 -Check
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\setup-dev-env.ps1 -Install
#>

[CmdletBinding()]
param(
    [switch]$Check,
    [switch]$Install
)

$ErrorActionPreference = "Stop"
if (-not $Check -and -not $Install) { $Check = $true }

function Get-CommandPath {
    param([string]$Name)
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { return $null }
    return $cmd.Source
}

function Get-FirstLine {
    param([string]$Exe, [string[]]$Arguments)
    try {
        $out = & $Exe @Arguments 2>&1 | Select-Object -First 1
        if ($null -eq $out) { return "" }
        return ([string]$out).Trim()
    } catch {
        return ""
    }
}

function Get-JavaExe {
    $java = Get-CommandPath "java"
    if ($java) { return $java }
    if ($env:JAVA_HOME) {
        $candidate = Join-Path $env:JAVA_HOME "bin\java.exe"
        if (Test-Path $candidate) { return $candidate }
    }
    return $null
}

function Get-AndroidSdkRoot {
    if ($env:ANDROID_HOME) { return $env:ANDROID_HOME }
    if ($env:ANDROID_SDK_ROOT) { return $env:ANDROID_SDK_ROOT }
    $default = Join-Path $env:LOCALAPPDATA "Android\Sdk"
    if (Test-Path $default) { return $default }
    return $null
}

function Show-EnvironmentReport {
    $rows = New-Object System.Collections.Generic.List[object]

    function Add-Row {
        param([string]$Component, [string]$Status, [string]$Detail)
        $rows.Add([pscustomobject]@{ Component = $Component; Status = $Status; Detail = $Detail })
    }

    $node = Get-CommandPath "node"
    if ($node) { Add-Row "Node.js" "OK" (Get-FirstLine $node @("--version")) } else { Add-Row "Node.js" "MISSING" "установите Node.js 22+" }

    $npm = Get-CommandPath "npm"
    if ($npm) { Add-Row "npm" "OK" (Get-FirstLine "cmd.exe" @("/c", "npm --version")) } else { Add-Row "npm" "MISSING" "идёт вместе с Node.js" }

    $git = Get-CommandPath "git"
    if ($git) { Add-Row "git" "OK" (Get-FirstLine $git @("--version")) } else { Add-Row "git" "MISSING" "установите Git for Windows" }

    $gh = Get-CommandPath "gh"
    if ($gh) { Add-Row "GitHub CLI" "OK" (Get-FirstLine $gh @("--version")) } else { Add-Row "GitHub CLI" "OPTIONAL" "не установлен" }

    $java = Get-JavaExe
    if ($java) {
        $javaVersion = ""
        try {
            $javaOut = & cmd.exe /c "java -version 2>&1" | ForEach-Object { [string]$_ }
            $javaVersion = ($javaOut | Where-Object { $_ -match 'version\s+"' } | Select-Object -First 1)
            if (-not $javaVersion) { $javaVersion = ($javaOut | Where-Object { $_ -match "version" } | Select-Object -First 1) }
            if (-not $javaVersion) { $javaVersion = $java }
        } catch {
            $javaVersion = $java
        }
        Add-Row "JDK" "OK" ([string]$javaVersion).Trim()
    } else {
        Add-Row "JDK 17+" "MISSING" "нужен для Gradle/Android и sdkmanager"
    }

    $sdkRoot = Get-AndroidSdkRoot
    if ($sdkRoot) {
        Add-Row "Android SDK" "OK" $sdkRoot
        $adb = Join-Path $sdkRoot "platform-tools\adb.exe"
        if (Test-Path $adb) { Add-Row "adb" "OK" (Get-FirstLine $adb @("version")) } else { Add-Row "adb" "MISSING" "sdkmanager: platform-tools" }
        $platformsDir = Join-Path $sdkRoot "platforms"
        $platforms = @()
        if (Test-Path $platformsDir) {
            $platforms = @(Get-ChildItem $platformsDir -Directory | Where-Object { $_.Name -like "android-*" } | ForEach-Object { $_.Name })
        }
        if ($platforms.Count -gt 0) {
            Add-Row "Android platforms" "OK" ($platforms -join ", ")
        } else {
            Add-Row "Android platforms" "MISSING" "sdkmanager: platforms;android-35"
        }
        $buildToolsDir = Join-Path $sdkRoot "build-tools"
        $buildTools = @()
        if (Test-Path $buildToolsDir) {
            $buildTools = @(Get-ChildItem $buildToolsDir -Directory | ForEach-Object { $_.Name })
        }
        if ($buildTools.Count -gt 0) {
            Add-Row "Android build-tools" "OK" ($buildTools -join ", ")
        } else {
            Add-Row "Android build-tools" "MISSING" "sdkmanager: build-tools;35.0.0"
        }
    } else {
        Add-Row "Android SDK" "MISSING" "запустите -Install или задайте ANDROID_HOME"
    }

    $gradle = Get-CommandPath "gradle"
    $gradleDists = Join-Path $env:USERPROFILE ".gradle\wrapper\dists"
    $gradleDistList = @()
    if (Test-Path $gradleDists) {
        $gradleDistList = @(Get-ChildItem $gradleDists -Directory | Where-Object { $_.Name -like "gradle-*" } | ForEach-Object { $_.Name })
    }
    if ($gradle) {
        Add-Row "Gradle" "OK" (Get-FirstLine $gradle @("--version"))
    } elseif (Test-Path (Join-Path $PSScriptRoot "..\gradlew.bat")) {
        Add-Row "Gradle" "OK" "проектный gradlew.bat"
    } elseif ($gradleDistList.Count -gt 0) {
        Add-Row "Gradle" "OK" ("wrapper dist кэширован: " + ($gradleDistList -join ", "))
    } else {
        Add-Row "Gradle" "MISSING" "добавьте Gradle wrapper в вехе 1.1 (gradle wrapper) или установите Gradle"
    }

    $cargo = Get-CommandPath "cargo"
    if ($cargo) {
        Add-Row "Rust/Cargo" "OK" (Get-FirstLine $cargo @("--version"))
        $rustc = Get-CommandPath "rustc"
        if ($rustc) { Add-Row "rustc" "OK" (Get-FirstLine $rustc @("--version")) } else { Add-Row "rustc" "MISSING" "переустановите rustup" }
    } else {
        Add-Row "Rust/Cargo" "MISSING" "нужен для desktop/ (Tauri v2); -Install ставит rustup"
    }

    $go = Get-CommandPath "go"
    if ($go) { Add-Row "Go" "OK" (Get-FirstLine $go @("version")) } else { Add-Row "Go" "MISSING" "нужен для сборки libbox.aar (gomobile); -Install ставит Go" }

    $cl = Get-CommandPath "cl"
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if ($cl) {
        Add-Row "MSVC (cl)" "OK" $cl
    } elseif (Test-Path $vswhere) {
        $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($vsPath) { Add-Row "MSVC" "OK" $vsPath } else { Add-Row "MSVC" "MISSING" "Build Tools for Visual Studio с C++ workload (нужен для Tauri/Rust)" }
    } else {
        Add-Row "MSVC" "MISSING" "Build Tools for Visual Studio с C++ workload (нужен для Tauri/Rust)"
    }

    $webviewDirs = @(
        (Join-Path ${env:ProgramFiles(x86)} "Microsoft\EdgeWebView\Application"),
        (Join-Path $env:ProgramFiles "Microsoft\EdgeWebView\Application")
    )
    $webviewFound = $false
    foreach ($webviewDir in $webviewDirs) {
        if (-not (Test-Path $webviewDir)) { continue }
        $webviewExe = Get-ChildItem -Path $webviewDir -Recurse -Filter "msedgewebview2.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($webviewExe) { $webviewFound = $true; break }
    }
    if ($webviewFound) {
        Add-Row "WebView2" "OK" "установлен"
    } else {
        Add-Row "WebView2" "WARN" "обычно уже есть в Windows 10/11; иначе установите Evergreen Runtime"
    }

    $rows | Format-Table -AutoSize

    $missing = @($rows | Where-Object { $_.Status -eq "MISSING" })
    Write-Host ("Готовность: " + ($rows.Count - $missing.Count) + "/" + $rows.Count + " компонентов; отсутствуют: " + (($missing | ForEach-Object { $_.Component }) -join ", "))
    Write-Host "Запуск -Install установит: Rust (rustup), Go, Android cmdline-tools + SDK. MSVC Build Tools и WebView2 ставятся отдельно по ссылкам Microsoft."
}

function Install-WithWinget {
    param([string]$Id, [string]$Label)
    $winget = Get-CommandPath "winget"
    if (-not $winget) {
        Write-Warning "winget не найден — установите $Label вручную."
        return $false
    }
    Write-Host "[install] $Label ($Id)..." -ForegroundColor Cyan
    & $winget install --id $Id --exact --silent --accept-source-agreements --accept-package-agreements
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "winget install $Id завершился с кодом $LASTEXITCODE. Установите $Label вручную."
        return $false
    }
    return $true
}

function Add-UserPathEntry {
    param([string]$Entry)
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $current) { $current = "" }
    $parts = $current -split ";" | Where-Object { $_ -ne "" }
    if ($parts -contains $Entry) { return }
    $next = (@($parts) + $Entry) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $next, "User")
    $env:Path = "$env:Path;$Entry"
}

function Install-AndroidSdk {
    $sdkRoot = Get-AndroidSdkRoot
    if (-not $sdkRoot) { $sdkRoot = Join-Path $env:LOCALAPPDATA "Android\Sdk" }
    $java = Get-JavaExe
    if (-not $java) {
        Write-Warning "JDK 17+ не найден — Android cmdline-tools требуют JDK. Установите JDK (например, Eclipse Temurin 21) и повторите -Install."
        return
    }

    $cmdlineRoot = Join-Path $sdkRoot "cmdline-tools"
    $latestDir = Join-Path $cmdlineRoot "latest"
    $sdkManager = Join-Path $latestDir "bin\sdkmanager.bat"

    if (-not (Test-Path $sdkManager)) {
        $zipUrl = "https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip"
        $zipPath = Join-Path $env:TEMP "roadshield-cmdline-tools.zip"
        $extractDir = Join-Path $env:TEMP "roadshield-cmdline-tools-extract"
        Write-Host "[install] Android command-line tools..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing
        if (Test-Path $extractDir) { Remove-Item -Recurse -Force $extractDir }
        Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
        New-Item -ItemType Directory -Force -Path $cmdlineRoot | Out-Null
        if (Test-Path $latestDir) { Remove-Item -Recurse -Force $latestDir }
        Move-Item -Path (Join-Path $extractDir "cmdline-tools") -Destination $latestDir
        Remove-Item -Force $zipPath -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force $extractDir -ErrorAction SilentlyContinue
    }

    if (-not (Test-Path $sdkManager)) {
        Write-Warning "Не удалось получить sdkmanager.bat. Скачайте command line tools вручную: https://developer.android.com/studio#command-line-tools-only"
        return
    }

    Write-Host "[install] sdkmanager: platform-tools, platforms;android-35, build-tools;35.0.0..." -ForegroundColor Cyan
    $answers = 1..40 | ForEach-Object { "y" }
    $answers | & $sdkManager "--sdk_root=$sdkRoot" "--licenses" | Out-Null
    & $sdkManager "--sdk_root=$sdkRoot" "platform-tools" "platforms;android-35" "build-tools;35.0.0"

    [Environment]::SetEnvironmentVariable("ANDROID_HOME", $sdkRoot, "User")
    [Environment]::SetEnvironmentVariable("ANDROID_SDK_ROOT", $sdkRoot, "User")
    $env:ANDROID_HOME = $sdkRoot
    $env:ANDROID_SDK_ROOT = $sdkRoot
    Add-UserPathEntry (Join-Path $sdkRoot "platform-tools")
    Add-UserPathEntry (Join-Path $latestDir "bin")
    Write-Host "[install] Android SDK готов: $sdkRoot" -ForegroundColor Green
}

if ($Install) {
    if (-not (Get-CommandPath "cargo")) {
        Install-WithWinget -Id "Rustlang.Rustup" -Label "Rust (rustup)" | Out-Null
    } else {
        Write-Host "[skip] Rust/Cargo уже установлен."
    }
    if (-not (Get-CommandPath "go")) {
        Install-WithWinget -Id "GoLang.Go" -Label "Go" | Out-Null
    } else {
        Write-Host "[skip] Go уже установлен."
    }
    Install-AndroidSdk
    Write-Host ""
    Write-Host "Готово (перезапустите терминал, чтобы обновился PATH)." -ForegroundColor Green
    Write-Host "Для Tauri также нужны: MSVC Build Tools (C++ workload) и WebView2 Runtime (обычно уже установлен в Windows 11)."
    Write-Host ""
}

Show-EnvironmentReport
