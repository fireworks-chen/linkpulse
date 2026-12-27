[CmdletBinding()]
param(
    [switch]$Reconfigure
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

$LinkPulseHttpsPort = 48184
$LinkPulseHttpPort = 48189
$LinkPulseLanCtrlPort = 48191
$LinkPulseRtspPort = 48210

function Find-ApolloExe {
    $candidates = @()
    if (-not [string]::IsNullOrWhiteSpace($ScriptDir)) {
        $candidates += (Join-Path $ScriptDir "core\linkpulse-engine.exe")
    }
    $candidates += @(
        "C:\Program Files\LinkPulse\core\linkpulse-engine.exe",
        "C:\Program Files\Apollo\apollo.exe",
        "C:\Program Files\Apollo\sunshine.exe",
        (Join-Path $env:LOCALAPPDATA "Apollo\apollo.exe"),
        (Join-Path $env:LOCALAPPDATA "Apollo\sunshine.exe")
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
    Write-Host "[ERROR] 未在当前目录找到 linkpulse-host.exe，请先完整解压 ZIP 包再运行。" -ForegroundColor Red
    Read-Host "按回车键退出"
    exit 1
}

Write-Section "瞬连 LinkPulse — Windows 11 被控端一键安装向导"
Write-Info "本向导将自动完成：安装/检测 Apollo（含 SudoVDA 虚拟屏）-> 放行防火墙 -> 绑定账号并启动免 PIN 被控服务。"

# 1. Install linkpulse-host.exe to %LOCALAPPDATA%\LinkPulse\bin
$InstallBinDir = Join-Path $env:LOCALAPPDATA "LinkPulse\bin"
New-Item -ItemType Directory -Force -Path $InstallBinDir | Out-Null
$InstalledExe = Join-Path $InstallBinDir "linkpulse-host.exe"
Copy-Item -Force $BundledExe $InstalledExe
Write-Ok "已安装被控守护程序到: $InstalledExe"

# 2. Check or download & install Apollo (Sunshine fork + signed SudoVDA)
Write-Section "步骤 1/4：检测或安装 Apollo（内置 SudoVDA 虚拟屏）"
$ApolloExe = Find-ApolloExe
if ($ApolloExe) {
    Write-Ok "已检测到本机 Apollo: $ApolloExe"
} else {
    Write-Warn "未在本机检测到 Apollo（Windows 高刷低延迟串流 + SudoVDA 虚拟屏引擎）。"
    $ans = Read-Host "是否现在自动从 GitHub 下载最新版 Apollo 安装包并启动安装？[Y/n]"
    if ([string]::IsNullOrWhiteSpace($ans) -or $ans -match "^[Yy]") {
        try {
            Write-Info "正在查询 ClassicOldSong/Apollo 最新发行版..."
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $release = Invoke-RestMethod -Uri "https://api.github.com/repos/ClassicOldSong/Apollo/releases/latest" -Headers @{ "User-Agent" = "LinkPulse-Installer" }
            $asset = $release.assets | Where-Object { $_.name -match "windows.*\.exe$" -or $_.name -match "installer.*\.exe$" } | Select-Object -First 1
            if (-not $asset) {
                $asset = $release.assets | Where-Object { $_.name -match "\.exe$" } | Select-Object -First 1
            }
            if (-not $asset) {
                throw "未在最新 Release 中找到 Windows .exe 安装包"
            }
            $InstallerPath = Join-Path $env:TEMP $asset.name
            Write-Info "正在下载 $($asset.name) ..."
            Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $InstallerPath -UseBasicParsing
            Write-Ok "下载完成，正在拉起 Apollo 安装向导（安装时请保持勾选 SudoVDA 虚拟显示器驱动）..."
            Start-Process -FilePath $InstallerPath -Wait
            $ApolloExe = Find-ApolloExe
            if ($ApolloExe) {
                Write-Ok "Apollo 安装完成: $ApolloExe"
            } else {
                Write-Warn "安装程序已退出，但未在默认路径找到 apollo.exe；若你更改了安装目录，稍后也可继续运行。"
            }
        } catch {
            Write-Warn "自动下载 Apollo 失败：$($_.Exception.Message)"
            Write-Info "请手动打开浏览器下载安装：https://github.com/ClassicOldSong/Apollo/releases/latest"
            Start-Process "https://github.com/ClassicOldSong/Apollo/releases/latest"
            Read-Host "手动安装完成后按回车继续"
            $ApolloExe = Find-ApolloExe
        }
    }
}

# Check LinkPulse host streaming HTTP (48189) & LAN control (48191) readiness
$httpReady = Test-LocalPort $LinkPulseHttpPort
$lanCtrlReady = Test-LocalPort $LinkPulseLanCtrlPort

if (-not $httpReady) {
    if ($ApolloExe) {
        Write-Info "正在尝试启动串流引擎后台服务（目标端口 $LinkPulseHttpPort / $LinkPulseLanCtrlPort）..."
        try { Start-Process -FilePath $ApolloExe -WindowStyle Hidden } catch {}
        Start-Sleep -Seconds 3
        $httpReady = Test-LocalPort $LinkPulseHttpPort
        $lanCtrlReady = Test-LocalPort $LinkPulseLanCtrlPort
    }
}

if ($httpReady) {
    Write-Ok "串流引擎 HTTP 端口 ($LinkPulseHttpPort) 已就绪。"
} else {
    Write-Warn "暂未检测到 $LinkPulseHttpPort 端口响应（如尚未启动引擎或正等待首次配置，稍后被控守护进程将自动拉起）。"
}

if ($lanCtrlReady) {
    Write-Ok "局域网控制与配对端口 ($LinkPulseLanCtrlPort) 已就绪。"
} else {
    Write-Info "局域网控制与配对端口 ($LinkPulseLanCtrlPort) 将在启动瞬连被控守护进程后自动监听。"
}

# 3. Configure Windows Firewall (Private/Domain profile)
Write-Section "步骤 2/4：配置局域网防火墙放行规则"
$fwAns = Read-Host "是否自动添加局域网专用网络防火墙放行规则（需弹出一次管理员授权）？[Y/n]"
if ([string]::IsNullOrWhiteSpace($fwAns) -or $fwAns -match "^[Yy]") {
    $tcpPorts = "$LinkPulseHttpsPort,$LinkPulseHttpPort,$LinkPulseLanCtrlPort,$LinkPulseRtspPort"
    $fwCmd = @"
netsh advfirewall firewall delete rule name="LinkPulse Stream TCP" >`$null 2>&1
netsh advfirewall firewall delete rule name="LinkPulse Stream TCP (Public LAN)" >`$null 2>&1
netsh advfirewall firewall delete rule name="LinkPulse Stream UDP" >`$null 2>&1
netsh advfirewall firewall delete rule name="LinkPulse Stream UDP (Public LAN)" >`$null 2>&1
netsh advfirewall firewall add rule name="LinkPulse Stream TCP" dir=in action=allow protocol=TCP localport=$tcpPorts profile=private,domain | Out-Null
netsh advfirewall firewall add rule name="LinkPulse Stream TCP (Public LAN)" dir=in action=allow protocol=TCP localport=$tcpPorts remoteip=localsubnet profile=public | Out-Null
netsh advfirewall firewall add rule name="LinkPulse Stream UDP" dir=in action=allow protocol=UDP localport=48192,48198-48200,$LinkPulseRtspPort,5353 profile=private,domain | Out-Null
netsh advfirewall firewall add rule name="LinkPulse Stream UDP (Public LAN)" dir=in action=allow protocol=UDP localport=48192,48198-48200,$LinkPulseRtspPort,5353 remoteip=localsubnet profile=public | Out-Null
"@
    try {
        Start-Process powershell -Verb RunAs -Wait -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", $fwCmd
        Write-Ok "已放行局域网专用/域网络 TCP $tcpPorts 与 UDP 48192,48198-48200,$LinkPulseRtspPort,5353。"
    } catch {
        Write-Warn "未完成管理员授权，已跳过防火墙配置（若主控端连不上请手动放行上述端口或切换网络为「专用网络」）。"
    }
}

# 4. Bind LinkPulse account & Apollo admin credentials
Write-Section "步骤 3/4：绑定瞬连账号与 Apollo 本地凭据（仅首次配置）"
$HostDataDir = Join-Path $env:APPDATA "LinkPulse\host"
$HostStateFile = Join-Path $HostDataDir "linkpulse_state.json"
$HostConfigFile = Join-Path $HostDataDir "host_config.json"

$NeedSetup = $Reconfigure -or -not (Test-Path $HostStateFile) -or -not (Test-Path $HostConfigFile)
$RunArgs = @("--manage-apollo")

if ($NeedSetup) {
    $serverUrl = Read-Host "1) 控制服务器地址（例如 http://192.168.5.14:8787）"
    while ([string]::IsNullOrWhiteSpace($serverUrl)) {
        $serverUrl = Read-Host "控制服务器地址不能为空，请重新输入（例如 http://192.168.5.14:8787）"
    }
    $serverUrl = $serverUrl.Trim()

    $account = Read-Host "2) 瞬连账号（与 Mac 客户端登录同一个账号）"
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

    $apolloUser = Read-Host "5) [可选] 本地 Apollo 管理员用户名（使用内置去壳引擎时直接回车跳过）"
    $apolloPass = ""
    if (-not [string]::IsNullOrWhiteSpace($apolloUser)) {
        $secApolloPass = Read-Host "6) 本地 Apollo 管理员密码" -AsSecureString
        $apolloPass = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secApolloPass)
        )
    }

    $RunArgs += @(
        "--server", $serverUrl,
        "--account", $account.Trim(),
        "--password", $password,
        "--name", $deviceName.Trim(),
        "--apollo-http-port", $LinkPulseHttpPort,
        "--apollo-https-port", $LinkPulseHttpsPort
    )
    if ($isRegister) { $RunArgs += "--register" }
    if (-not [string]::IsNullOrWhiteSpace($apolloUser)) {
        $RunArgs += @("--apollo-user", $apolloUser.Trim(), "--apollo-pass", $apolloPass)
    }

    Write-Info "正在执行环境自检 (--doctor)..."
    $DoctorArgs = @(
        "--doctor",
        "--server", $serverUrl,
        "--apollo-http-port", $LinkPulseHttpPort,
        "--apollo-https-port", $LinkPulseHttpsPort
    )
    if (-not [string]::IsNullOrWhiteSpace($apolloUser)) {
        $DoctorArgs += @("--apollo-user", $apolloUser.Trim(), "--apollo-pass", $apolloPass)
    }
    & $InstalledExe @DoctorArgs
} else {
    Write-Ok "检测到已有本地配置 ($HostDataDir)，将直接复用已保存账号与 Apollo 凭据。"
}

# 5. Startup & Desktop shortcut
Write-Section "步骤 4/4：开机自启与桌面快捷方式"
$autoStart = Read-Host "是否设置开机自动在后台启动瞬连被控端？[Y/n]"
if ([string]::IsNullOrWhiteSpace($autoStart) -or $autoStart -match "^[Yy]") {
    $RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    $CmdVal = "`"$InstalledExe`" --manage-apollo"
    Set-ItemProperty -Path $RegPath -Name "LinkPulseHost" -Value $CmdVal
    Write-Ok "已添加到当前用户开机自启 (LinkPulseHost)。"
}

try {
    $WshShell = New-Object -ComObject WScript.Shell
    $Desktop = [Environment]::GetFolderPath("Desktop")
    $Shortcut = $WshShell.CreateShortcut((Join-Path $Desktop "瞬连 LinkPulse 被控端.lnk"))
    $Shortcut.TargetPath = $InstalledExe
    $Shortcut.Arguments = "--manage-apollo"
    $Shortcut.WorkingDirectory = $InstallBinDir
    $Shortcut.Description = "启动瞬连 LinkPulse Windows 被控守护进程"
    $Shortcut.Save()
    Write-Ok "已在桌面创建快捷方式：瞬连 LinkPulse 被控端"
} catch {
    Write-Warn "创建桌面快捷方式失败（不影响正常运行）。"
}

Write-Section "启动瞬连 LinkPulse Windows 被控守护进程"
Write-Ok "现在回到你的 Mac 版瞬连客户端，左侧设备列表将自动出现本机，点击「进入桌面」即可零 PIN 秒连！"
Write-Host "按 Ctrl+C 可停止运行；后续可直接双击桌面快捷方式或 2_启动被控服务.bat 启动。" -ForegroundColor DarkGray
Write-Host ""

& $InstalledExe @RunArgs
