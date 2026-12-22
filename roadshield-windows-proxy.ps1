<#
.SYNOPSIS
    RoadShield v1.2 — Быстрое подключение ноутбука Windows к раздаче прокси с телефона (Hotspot Proxy Share).

.DESCRIPTION
    Поддерживает три режима работы без прав администратора (уровень HKCU + переменные среды):
      -Mode Pac    : (Рекомендуется) Подключает динамический proxy.pac с телефона для Split Tunneling
                     в браузерах и системных приложениях Windows + задаёт прокси-переменные для CLI/Antigravity.
      -Mode Full   : Включает системный HTTP/SOCKS прокси Windows для всего трафика + CLI-переменные.
      -Mode EnvOnly: Задаёт прокси только в текущей сессии PowerShell (для запуска Antigravity, curl, git, npm).
      -Off         : Полностью отключает PAC, системный прокси и очищает переменные среды.

.EXAMPLE
    .\roadshield-windows-proxy.ps1 -PhoneIp 192.168.43.1 -User rsuser -Pass "MyPass123" -Mode Pac
.EXAMPLE
    .\roadshield-windows-proxy.ps1 -Off
#>

[CmdletBinding(DefaultParameterSetName = "Enable")]
param(
    [Parameter(ParameterSetName = "Enable", Mandatory = $false)]
    [string]$PhoneIp = "192.168.43.1",

    [Parameter(ParameterSetName = "Enable")]
    [int]$ProxyPort = 10808,

    [Parameter(ParameterSetName = "Enable")]
    [int]$PacPort = 10809,

    [Parameter(ParameterSetName = "Enable")]
    [string]$User = "",

    [Parameter(ParameterSetName = "Enable")]
    [string]$Pass = "",

    [Parameter(ParameterSetName = "Enable")]
    [ValidateSet("Pac", "Full", "EnvOnly")]
    [string]$Mode = "Pac",

    [Parameter(ParameterSetName = "Enable")]
    [switch]$PersistEnv,

    [Parameter(ParameterSetName = "Disable", Mandatory = $true)]
    [switch]$Off
)

$ErrorActionPreference = "Stop"
$RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

function Update-WinInetSettings {
    $signature = @"
[DllImport("wininet.dll", SetLastError = true)]
public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
"@
    if (-not ("WinInetNative" -as [type])) {
        Add-Type -MemberDefinition $signature -Name "WinInetNative" -Namespace "RoadShield" -PassThru | Out-Null
    }
    # INTERNET_OPTION_SETTINGS_CHANGED (39) & INTERNET_OPTION_REFRESH (37)
    [void][RoadShield.WinInetNative]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
    [void][RoadShield.WinInetNative]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
}

function Clear-ProxyEnvVars {
    param([bool]$IncludeUserScope = $true)
    $vars = @("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy")
    foreach ($v in $vars) {
        Remove-Item "Env:$v" -ErrorAction SilentlyContinue
        if ($IncludeUserScope) {
            [Environment]::SetEnvironmentVariable($v, $null, "User")
        }
    }
}

if ($Off) {
    Set-ItemProperty -Path $RegPath -Name "ProxyEnable" -Value 0 -Type DWord
    Remove-ItemProperty -Path $RegPath -Name "AutoConfigURL" -ErrorAction SilentlyContinue
    Update-WinInetSettings
    Clear-ProxyEnvVars -IncludeUserScope $true
    Write-Host "[RoadShield] Прокси и PAC-скрипт отключены, переменные среды очищены." -ForegroundColor Green
    return
}

# Формируем URL с URL-кодированием логина/пароля (если заданы)
$authPrefix = ""
if (-not [string]::IsNullOrEmpty($User)) {
    $encUser = [Uri]::EscapeDataString($User)
    $encPass = [Uri]::EscapeDataString($Pass)
    $authPrefix = "${encUser}:${encPass}@"
}

$httpProxyUrl = "http://${authPrefix}${PhoneIp}:${ProxyPort}"
$socksProxyUrl = "socks5h://${authPrefix}${PhoneIp}:${ProxyPort}"
$pacUrl = "http://${PhoneIp}:${PacPort}/proxy.pac"
$noProxyList = "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local,.ru,.xn--p1ai,.su,.by"

# Переменные среды для CLI, Git, Node.js и десктопных AI-инструментов (включая Antigravity)
$env:HTTP_PROXY  = $httpProxyUrl
$env:HTTPS_PROXY = $httpProxyUrl
$env:ALL_PROXY   = $socksProxyUrl
$env:NO_PROXY    = $noProxyList

if ($PersistEnv) {
    [Environment]::SetEnvironmentVariable("HTTP_PROXY",  $httpProxyUrl,  "User")
    [Environment]::SetEnvironmentVariable("HTTPS_PROXY", $httpProxyUrl,  "User")
    [Environment]::SetEnvironmentVariable("ALL_PROXY",   $socksProxyUrl, "User")
    [Environment]::SetEnvironmentVariable("NO_PROXY",    $noProxyList,   "User")
}

switch ($Mode) {
    "Pac" {
        # Быстрая проверка доступности proxy.pac на телефоне
        try {
            $resp = Invoke-WebRequest -Uri $pacUrl -TimeoutSec 3 -UseBasicParsing
            if ($resp.StatusCode -ne 200) {
                Write-Warning "PAC-сервер ответил кодом $($resp.StatusCode). Проверьте тумблер 'Раздать на ноутбук'."
            }
        } catch {
            Write-Warning "Не удалось достучаться до $pacUrl (убедитесь, что ноутбук подключён к точке доступа телефона)."
        }

        Set-ItemProperty -Path $RegPath -Name "ProxyEnable" -Value 0 -Type DWord
        Set-ItemProperty -Path $RegPath -Name "AutoConfigURL" -Value $pacUrl -Type String
        Update-WinInetSettings

        Write-Host "[RoadShield] Режим PAC включён: $pacUrl" -ForegroundColor Cyan
        Write-Host "  - Браузеры и система: Split Tunneling через PAC (при первом запросе введите логин/пароль из приложения)." -ForegroundColor Gray
        Write-Host "  - Текущая консоль (Antigravity/CLI): HTTP_PROXY и ALL_PROXY (socks5h) настроены." -ForegroundColor Gray
    }
    "Full" {
        Remove-ItemProperty -Path $RegPath -Name "AutoConfigURL" -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $RegPath -Name "ProxyEnable" -Value 1 -Type DWord
        Set-ItemProperty -Path $RegPath -Name "ProxyServer" -Value "${PhoneIp}:${ProxyPort}" -Type String
        Set-ItemProperty -Path $RegPath -Name "ProxyOverride" -Value "localhost;127.*;10.*;172.16.*;192.168.*;*.ru;*.su;*.by;<local>" -Type String
        Update-WinInetSettings

        Write-Host "[RoadShield] Полный системный прокси включён: ${PhoneIp}:${ProxyPort}" -ForegroundColor Cyan
    }
    "EnvOnly" {
        Write-Host "[RoadShield] Заданы только переменные среды в текущей сессии PowerShell." -ForegroundColor Cyan
        Write-Host "  HTTP_PROXY  = http://***@${PhoneIp}:${ProxyPort}" -ForegroundColor Gray
        Write-Host "  ALL_PROXY   = socks5h://***@${PhoneIp}:${ProxyPort}" -ForegroundColor Gray
    }
}

Write-Host "Для отключения выполните: .\roadshield-windows-proxy.ps1 -Off" -ForegroundColor Yellow
