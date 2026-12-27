<#
.SYNOPSIS
    [遗留 CLI 开发与高级部署脚本] 瞬连 LinkPulse Windows 命令行被控端向导。

.DESCRIPTION
    常规 Windows 10 / Windows 11 用户推荐直接使用一体化安装包 `LinkPulse-Setup-x64.exe`
    （内置桌面端、LinkPulseService 系统服务、去壳无头引擎与 SudoVDA 驱动）。

    本脚本仅面向需要手动运行独立 `linkpulse-host.exe` CLI 守护进程（连接自建控制服务器）
    或进行开发调试的高级用户。已统一端口口径为 LinkPulse 专属端口（HTTP 48189 / HTTPS 48184 /
    局域网控制 48191 / RTSP 48210），并默认仅放行 `profile=private,domain` 防火墙规则
    （不默认放行 `public`，仅在显式传入 `-AllowPublicLan` 时放行公用网络同子网）。
#>
[CmdletBinding()]
param(
    [switch]$Reconfigure,
    [switch]$AllowPublicLan,
    [int]$StreamHttpPort = 48189,
    [int]$StreamHttpsPort = 48184,
    [int]$LanControlPort = 48191,
    [int]$RtspPort = 48210
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

function Write-Section([string]$Title) {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
}

function Write-Ok([string]$Msg)   { Write-Host "[OK]   $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg) { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }
function Write-Info([string]$Msg) { Write-Host "[INFO] $Msg" -ForegroundColor White }

function Find-LinkPulseEngineExe {
    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($ScriptDir)) {
        $candidates += (Join-Path $ScriptDir "core\linkpulse-engine.exe")
        $candidates += (Join-Path $ScriptDir "linkpulse-engine.exe")
    }
    $candidates += @(
        (Join-Path $env:ProgramFiles "LinkPulse\core\linkpulse-engine.exe"),
        "C:\Program Files\LinkPulse\core\linkpulse-engine.exe",
        (Join-Path $env:LOCALAPPDATA "LinkPulse\core\linkpulse-engine.exe")
    )
    foreach ($p in $candidates) {
        if ($p -and (Test-Path $p)) { return $p }
    }
    return $null
}

function Test-LocalPort([int]$Port) {
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(500, $false)
        if ($ok) { $client.EndConnect($iar) }
        $client.Close()
        return $ok
    } catch {
        return $false
    }
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BundledExe = Join-Path $ScriptDir "linkpulse-host.exe"
if (-not (Test-Path $BundledExe)) {
    Write-Host "[ERROR] 未在当前目录找到 linkpulse-host.exe，请先完整解压工具包再运行。" -ForegroundColor Red
    Read-Host "按回车键退出"
    exit 1
}

Write-Section "瞬连 LinkPulse — Windows CLI 被控端开发/手动配置向导（遗留脚本）"
Write-Warn "提示：普通桌面用户建议直接使用一体化安装包 LinkPulse-Setup-x64.exe，无需运行此 CLI 脚本。"
Write-Info "本向导使用 LinkPulse 统一端口（HTTP $StreamHttpPort / HTTPS $StreamHttpsPort / 控制 $LanControlPort / RTSP $RtspPort）。"

# 1. Install linkpulse-host.exe to %LOCALAPPDATA%\LinkPulse\bin
$InstallBinDir = Join-Path $env:LOCALAPPDATA "LinkPulse\bin"
New-Item -ItemType Directory -Force -Path $InstallBinDir | Out-Null
$InstalledExe = Join-Path $InstallBinDir "linkpulse-host.exe"
Copy-Item -Force $BundledExe $InstalledExe
Write-Ok "已安装被控 CLI 守护程序到: $InstalledExe"

# 2. Check LinkPulseService & bundled LinkPulse engine readiness (no legacy third-party downloads)
Write-Section "步骤 1/4：检测 LinkPulseService 系统服务与内置串流引擎"
$ServiceStatus = Get-Service -Name "LinkPulseService" -ErrorAction SilentlyContinue
if ($ServiceStatus) {
    Write-Ok "已检测到 LinkPulseService 系统服务（当前状态：$($ServiceStatus.Status)）。"
} else {
    Write-Warn "未检测到 LinkPulseService 系统服务。若需锁屏/UAC/虚拟屏完整能力，请安装 LinkPulse-Setup-x64.exe。"
}

$EngineExe = Find-LinkPulseEngineExe
if ($EngineExe) {
    Write-Ok "已检测到内置 LinkPulse 串流引擎: $EngineExe"
} else {
    Write-Warn "未在默认目录找到 LinkPulse 内置串流引擎 (linkpulse-engine.exe)。"
}

$httpReady = Test-LocalPort $StreamHttpPort
$lanCtrlReady = Test-LocalPort $LanControlPort

if ($httpReady) {
    Write-Ok "LinkPulse 串流引擎 HTTP 端口 ($StreamHttpPort) 已就绪。"
} else {
    Write-Warn "暂未检测到本地 $StreamHttpPort 端口监听，请确认 LinkPulseService 已启用「允许本机被远程」或稍后由守护进程拉起。"
}

if ($lanCtrlReady) {
    Write-Ok "LinkPulse 局域网控制与配对端口 ($LanControlPort) 已就绪。"
} else {
    Write-Info "LinkPulse 局域网控制与配对端口 ($LanControlPort) 将在启动瞬连被控服务后自动监听。"
}

# 3. Configure Windows Firewall (Private/Domain ONLY by default; public requires -AllowPublicLan)
Write-Section "步骤 2/4：配置局域网防火墙放行规则（默认仅专用/域网络）"
$fwAns = Read-Host "是否自动添加「专用/域网络」(profile=private,domain) 防火墙放行规则（需管理员授权）？[Y/n]"
if ([string]::IsNullOrWhiteSpace($fwAns) -or $fwAns -match "^[Yy]") {
    $tcpPorts = "$StreamHttpsPort,$StreamHttpPort,$LanControlPort,$RtspPort"
    $udpPorts = "48192,48198-48200,$RtspPort,5353"
    $fwLines = @(
        'netsh advfirewall firewall delete rule name="LinkPulse Stream TCP" >$null 2>&1',
        'netsh advfirewall firewall delete rule name="LinkPulse Stream TCP (Public LAN)" >$null 2>&1',
        'netsh advfirewall firewall delete rule name="LinkPulse Stream UDP" >$null 2>&1',
        'netsh advfirewall firewall delete rule name="LinkPulse Stream UDP (Public LAN)" >$null 2>&1',
        "netsh advfirewall firewall add rule name=`"LinkPulse Stream TCP`" dir=in action=allow protocol=TCP localport=$tcpPorts profile=private,domain | Out-Null",
        "netsh advfirewall firewall add rule name=`"LinkPulse Stream UDP`" dir=in action=allow protocol=UDP localport=$udpPorts profile=private,domain | Out-Null"
    )
    if ($AllowPublicLan) {
        Write-Warn "已传入 -AllowPublicLan：将额外放行公用网络同子网 (profile=public, remoteip=localsubnet)，请勿在不可信公用 Wi-Fi 使用。"
        $fwLines += "netsh advfirewall firewall add rule name=`"LinkPulse Stream TCP (Public LAN)`" dir=in action=allow protocol=TCP localport=$tcpPorts remoteip=localsubnet profile=public | Out-Null"
        $fwLines += "netsh advfirewall firewall add rule name=`"LinkPulse Stream UDP (Public LAN)`" dir=in action=allow protocol=UDP localport=$udpPorts remoteip=localsubnet profile=public | Out-Null"
    }
    $fwCmd = $fwLines -join "`n"
    try {
        Start-Process powershell -Verb RunAs -Wait -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", $fwCmd
        Write-Ok "已放行专用/域网络 TCP $tcpPorts 与 UDP $udpPorts。"
    } catch {
        Write-Warn "未完成管理员授权，已跳过防火墙配置（请确认网络类型为「专用网络」并放行上述端口）。"
    }
}

# 4. Configure LinkPulse control-server binding (CLI daemon mode)
Write-Section "步骤 3/4：配置瞬连 CLI 控制服务器连接（仅首次配置）"
$HostDataDir = Join-Path $env:APPDATA "LinkPulse\host"
$HostStateFile = Join-Path $HostDataDir "linkpulse_state.json"
$HostConfigFile = Join-Path $HostDataDir "host_config.json"

$NeedSetup = $Reconfigure -or -not (Test-Path $HostStateFile) -or -not (Test-Path $HostConfigFile)
$RunArgs = @(
    "--apollo-http-port", "$StreamHttpPort",
    "--apollo-https-port", "$StreamHttpsPort"
)

if ($NeedSetup) {
    $serverUrl = Read-Host "1) 控制服务器地址（例如 http://192.168.5.14:8787）"
    while ([string]::IsNullOrWhiteSpace($serverUrl)) {
        $serverUrl = Read-Host "控制服务器地址不能为空，请重新输入（例如 http://192.168.5.14:8787）"
    }
    $serverUrl = $serverUrl.Trim()

    $account = Read-Host "2) 瞬连账号"
    while ([string]::IsNullOrWhiteSpace($account)) {
        $account = Read-Host "账号不能为空，请重新输入"
    }

    $secPass = Read-Host "3) 瞬连密码" -AsSecureString
    $password = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
        [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secPass)
    )

    $regAns = Read-Host "   这是首次使用需要顺便注册新账号吗？[y/N]"
    $isRegister = $regAns -match "^[Yy]"

    $defaultName = $env:COMPUTERNAME
    $deviceName = Read-Host "4) 本机显示名称（直接回车默认：$defaultName）"
    if ([string]::IsNullOrWhiteSpace($deviceName)) { $deviceName = $defaultName }

    $apolloUser = Read-Host "5) [可选] 本地串流引擎管理员用户名（使用内置去壳引擎时直接回车跳过）"
    $apolloPass = ""
    if (-not [string]::IsNullOrWhiteSpace($apolloUser)) {
        $secApolloPass = Read-Host "6) 本地串流引擎管理员密码" -AsSecureString
        $apolloPass = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secApolloPass)
        )
    }

    $RunArgs += @(
        "--server", $serverUrl,
        "--account", $account.Trim(),
        "--password", $password,
        "--name", $deviceName.Trim()
    )
    if ($isRegister) { $RunArgs += "--register" }
    if (-not [string]::IsNullOrWhiteSpace($apolloUser)) {
        $RunArgs += @("--apollo-user", $apolloUser.Trim(), "--apollo-pass", $apolloPass)
    }

    Write-Info "正在执行环境自检 (--doctor)..."
    $DoctorArgs = @(
        "--doctor",
        "--server", $serverUrl,
        "--apollo-http-port", "$StreamHttpPort",
        "--apollo-https-port", "$StreamHttpsPort"
    )
    if (-not [string]::IsNullOrWhiteSpace($apolloUser)) {
        $DoctorArgs += @("--apollo-user", $apolloUser.Trim(), "--apollo-pass", $apolloPass)
    }
    & $InstalledExe @DoctorArgs
} else {
    Write-Ok "检测到已有本地配置 ($HostDataDir)，将直接复用已保存账号与端口配置。"
}

# 5. Startup & Desktop shortcut
Write-Section "步骤 4/4：开机自启与桌面快捷方式"
$autoStart = Read-Host "是否设置当前用户开机自动启动 CLI 守护进程？[y/N]"
if ($autoStart -match "^[Yy]") {
    $RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    $CmdVal = "`"$InstalledExe`" --apollo-http-port $StreamHttpPort --apollo-https-port $StreamHttpsPort"
    Set-ItemProperty -Path $RegPath -Name "LinkPulseHost" -Value $CmdVal
    Write-Ok "已添加到当前用户开机自启 (LinkPulseHost)。"
}

try {
    $WshShell = New-Object -ComObject WScript.Shell
    $Desktop = [Environment]::GetFolderPath("Desktop")
    $Shortcut = $WshShell.CreateShortcut((Join-Path $Desktop "瞬连 LinkPulse CLI 被控端.lnk"))
    $Shortcut.TargetPath = $InstalledExe
    $Shortcut.Arguments = "--apollo-http-port $StreamHttpPort --apollo-https-port $StreamHttpsPort"
    $Shortcut.WorkingDirectory = $InstallBinDir
    $Shortcut.Description = "启动瞬连 LinkPulse Windows CLI 被控守护进程（遗留开发模式）"
    $Shortcut.Save()
    Write-Ok "已在桌面创建快捷方式：瞬连 LinkPulse CLI 被控端"
} catch {
    Write-Warn "创建桌面快捷方式失败（不影响正常运行）。"
}

Write-Section "启动瞬连 LinkPulse Windows CLI 被控守护进程"
Write-Host "按 Ctrl+C 可停止运行；日常桌面使用推荐直接通过瞬连 LinkPulse 桌面端与 LinkPulseService 管理。" -ForegroundColor DarkGray
Write-Host ""

& $InstalledExe @RunArgs
