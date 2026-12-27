; ============================================================================
; 瞬连 LinkPulse — Windows 11 一体化离线安装程序 (All-in-One NSIS Installer)
; GPL-3.0-or-later
;
; 内置打包内容（单应用一体化，对外零第三方品牌、零额外运行库安装）：
;   1. 瞬连 LinkPulse 桌面端（Apple 极简蓝白界面、主控 + 被控融合与系统托盘）
;   2. LinkPulseService.exe 系统服务（Session 0 锁屏/UAC/SendSAS + Named Pipe IPC）
;   3. 去壳无头串流引擎（$INSTDIR\core\linkpulse-engine.exe、DirectX 着色器与可选自签开源 SudoVDA 驱动，CN=sudovda@su.mk）
;   4. App-Local MSVC 运行库与预编译 FFmpeg 7.1.1 GPLv3 解码 DLL（含 LICENSE / README / THIRD_PARTY_NOTICES.md）
;   5. 最小权限局域网防火墙放行规则（默认仅放行 profile=private,domain；公用局域网同子网放行默认关闭且可选）
;   6. C:\ProgramData\LinkPulse\{engine,logs} 严格 ACL 保护与 SoftwareSASGeneration = 1
;   7. 严格安装时序：若用户显式勾选可选 SudoVDA 驱动，将在防火墙放行后、启动 LinkPulseService 前完成注册
; ============================================================================

Unicode True
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"

!ifndef APP_VERSION
  !define APP_VERSION "0.1.0"
!endif
!ifndef STAGE_DIR
  !define STAGE_DIR "..\..\dist\win-allinone-stage"
!endif
!ifndef ICON_PATH
  !define ICON_PATH "..\..\apps\desktop\src-tauri\icons\icon.ico"
!endif
!ifndef OUT_EXE
  !define OUT_EXE "..\..\dist\LinkPulse-Setup-x64.exe"
!endif

!define APP_NAME "瞬连 LinkPulse"
!define APP_NAME_EN "LinkPulse"
!define APP_PUBLISHER "LinkPulse Contributors"
!define APP_URL "https://github.com/fireworks-chen/linkpulse"
!define APP_EXE "linkpulse-desktop.exe"
!define SERVICE_EXE "linkpulse-service.exe"
!define SERVICE_NAME "LinkPulseService"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\LinkPulse"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define POLICIES_SYS_KEY "SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

Name "${APP_NAME} ${APP_VERSION}"
OutFile "${OUT_EXE}"
InstallDir "$PROGRAMFILES64\LinkPulse"
InstallDirRegKey HKLM "Software\LinkPulse" "InstallDir"
RequestExecutionLevel admin
ShowInstDetails show
ShowUnInstDetails show

VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName" "LinkPulse Windows All-in-One"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "LinkPulse Windows All-in-One Installer (Desktop + LinkPulseService + Streaming Engine + SudoVDA)"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" "GPL-3.0-or-later"

; Modern UI configuration
!define MUI_ICON "${ICON_PATH}"
!define MUI_UNICON "${ICON_PATH}"
!define MUI_ABORTWARNING
!define MUI_COMPONENTSPAGE_SMALLDESC

!define MUI_WELCOMEPAGE_TITLE "欢迎安装 瞬连 LinkPulse"
!define MUI_WELCOMEPAGE_TEXT "本安装包已内置全部核心组件，开箱即用，无需额外下载或安装运行库：$\r$\n$\r$\n• 瞬连 LinkPulse 一体化桌面端（主控 + 被控融合、局域网零账号自动发现）$\r$\n• 内置 LinkPulseService 系统服务与去壳无头串流引擎（锁屏/UAC/Ctrl+Alt+Del 支持）$\r$\n• 可选安装开源虚拟显示器驱动 SudoVDA（CN=sudovda@su.mk 自签证书，默认不勾选，按需在组件页开启）与最小权限局域网防火墙规则$\r$\n$\r$\n点击「下一步」继续安装。"

!define MUI_FINISHPAGE_TITLE "瞬连 LinkPulse 安装完成"
!define MUI_FINISHPAGE_TEXT "瞬连 LinkPulse 桌面端与系统被控服务已安装就绪（如未勾选可选的 SudoVDA 自签虚拟显示器驱动，将直接使用物理显示器）。$\r$\n$\r$\n打开瞬连即可在局域网内自动发现同网段设备，点击配对确认即可享受超低延迟原生远控。"
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "立即启动 瞬连 LinkPulse"
!define MUI_FINISHPAGE_RUN_FUNCTION "LaunchLinkPulseAsUser"

; Installer pages
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

; Uninstaller pages
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

; Languages (Simplified Chinese primary, English fallback)
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

; ============================================================================
; Init
; ============================================================================
Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP|MB_OK "瞬连 LinkPulse 仅支持 64 位 Windows 10 / Windows 11 系统。"
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  InitPluginsDir
FunctionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext all
FunctionEnd

; Launch as the normal logged-in desktop user via Explorer so WebView2 and %APPDATA%
; always run under the user's non-elevated session.
Function LaunchLinkPulseAsUser
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\${APP_EXE}"'
FunctionEnd

; ============================================================================
; Shared Macro: Stop LinkPulseService and poll `sc query` up to 10s for STOPPED
; (prevents locked binaries on upgrade and DELETE_PENDING services on uninstall).
; Strictly stops ONLY LinkPulse's own service/processes; NEVER touches ApolloService/sunshinesvc.
; ============================================================================
!macro StopLinkPulseServiceAndWait
  DetailPrint "正在停止旧版运行中的瞬连进程与 ${SERVICE_NAME} 服务（最长等待 10 秒）..."
  nsExec::ExecToLog 'sc.exe stop ${SERVICE_NAME}'
  Pop $0

  StrCpy $R1 "0"
  ${For} $R0 1 20
    nsExec::ExecToStack 'sc.exe query ${SERVICE_NAME}'
    Pop $0
    Pop $1
    ${If} $0 == 1060
      ; ERROR_SERVICE_DOES_NOT_EXIST
      StrCpy $R1 "1"
      ${ExitFor}
    ${EndIf}
    nsExec::Exec 'cmd.exe /C sc.exe query ${SERVICE_NAME} | findstr /C:STOPPED >nul 2>&1'
    Pop $2
    ${If} $2 == 0
      StrCpy $R1 "1"
      ${ExitFor}
    ${EndIf}
    Sleep 500
  ${Next}

  ${If} $R1 != "1"
    DetailPrint "警告: ${SERVICE_NAME} 在 10 秒内未完成停止，正在强制结束残留服务进程..."
    nsExec::ExecToLog 'taskkill /F /IM ${SERVICE_EXE}'
    Pop $0
    Sleep 500
  ${Else}
    DetailPrint "${SERVICE_NAME} 已确认处于 STOPPED 状态。"
  ${EndIf}

  nsExec::ExecToLog 'taskkill /F /IM linkpulse-desktop.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-host.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-engine.exe'
  Pop $0
  Sleep 300
!macroend

; ============================================================================
; Compile-Time Prohibited Driver & Staging Compliance Gate (RL-04)
; Refuses to compile the NSIS installer if STAGE_DIR contains any prohibited
; third-party/proprietary driver artifacts (kernel .sys drivers, unexpected
; .inf/.cat files, or banned audio/gamepad driver binaries).
; ============================================================================
!system 'powershell -NoProfile -ExecutionPolicy Bypass -File "${__FILEDIR__}\..\verify-release.ps1" -StagingDir "${STAGE_DIR}" -StagingOnly' = 0

; ============================================================================
; Section 1: Core Desktop App + LinkPulseService + De-shelled Engine (Required)
; ============================================================================
Section "瞬连 LinkPulse 桌面端与内置系统被控服务（必选）" SEC_CORE
  SectionIn RO

  !insertmacro StopLinkPulseServiceAndWait

  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}\linkpulse-desktop.exe"
  File "${STAGE_DIR}\linkpulse-service.exe"
  File "${STAGE_DIR}\LICENSE"
  File "${STAGE_DIR}\THIRD_PARTY_NOTICES.md"
  File "${STAGE_DIR}\corresponding_source_manifest.json"
  File /nonfatal "${STAGE_DIR}\CORRESPONDING-SOURCE-PROVENANCE.json"
  File /nonfatal "${STAGE_DIR}\FFMPEG-LICENSE.txt"
  File /nonfatal "${STAGE_DIR}\FFMPEG-README.txt"

  ; App-Local MSVC CRT runtime DLLs (zero VC++ Redistributable dependency)
  File /nonfatal "${STAGE_DIR}\vcruntime140.dll"
  File /nonfatal "${STAGE_DIR}\vcruntime140_1.dll"
  File /nonfatal "${STAGE_DIR}\msvcp140.dll"

  ; Prebuilt FFmpeg 7.1.1 GPLv3 shared decoder DLLs (avcodec / avutil / swresample / swscale)
  File /nonfatal "${STAGE_DIR}\avcodec*.dll"
  File /nonfatal "${STAGE_DIR}\avutil*.dll"
  File /nonfatal "${STAGE_DIR}\swresample*.dll"
  File /nonfatal "${STAGE_DIR}\swscale*.dll"

  ; Bundled de-shelled headless streaming engine + DirectX shaders + byte-for-byte intact SudoVDA files
  ; Defense-in-depth: strictly exclude any kernel driver (.sys) in addition to the compile-time RL-04 gate above.
  SetOutPath "$INSTDIR\core"
  !ifdef HAS_CORE_ENGINE
    File /r /x "*.sys" "${STAGE_DIR}\core\*.*"
  !else
    File /nonfatal /r /x "*.sys" "${STAGE_DIR}\core\*.*"
  !endif

  ; Companion CLI utilities
  SetOutPath "$INSTDIR\tools"
  File /nonfatal "${STAGE_DIR}\tools\linkpulse-host.exe"
  File /nonfatal "${STAGE_DIR}\tools\linkpulse-server.exe"
  File /nonfatal "${STAGE_DIR}\vcruntime140.dll"
  File /nonfatal "${STAGE_DIR}\vcruntime140_1.dll"
  File /nonfatal "${STAGE_DIR}\msvcp140.dll"

  ; Prepare C:\ProgramData\LinkPulse\{engine,logs} ($APPDATA resolves to C:\ProgramData under SetShellVarContext all)
  DetailPrint "正在初始化系统级数据目录并配置安全访问控制 (SYSTEM + Administrators)..."
  CreateDirectory "$APPDATA\LinkPulse"
  CreateDirectory "$APPDATA\LinkPulse\engine"
  CreateDirectory "$APPDATA\LinkPulse\logs"
  ; Locale-independent well-known SIDs: *S-1-5-18 = SYSTEM, *S-1-5-32-544 = Administrators
  nsExec::ExecToLog 'icacls "$APPDATA\LinkPulse" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F"'
  Pop $0

  ; Enable SoftwareSASGeneration = 1 so Session 0 LinkPulseService can inject Ctrl+Alt+Del (SendSAS)
  DetailPrint "正在启用服务级安全注意序列支持 (SoftwareSASGeneration = 1)..."
  WriteRegDWORD HKLM "${POLICIES_SYS_KEY}" "SoftwareSASGeneration" 1

  ; Register/configure LinkPulseService NOW, but defer `sc start` until AFTER SudoVDA driver
  ; registration and firewall rules complete (prevents race where engine launches before VDA exists).
  DetailPrint "正在注册并配置 ${SERVICE_NAME} 系统服务（将在驱动注册完成后启动）..."
  nsExec::ExecToLog 'sc.exe create ${SERVICE_NAME} binPath= "\"$INSTDIR\${SERVICE_EXE}\"" start= auto DisplayName= "LinkPulse Remote Host Service"'
  Pop $0
  nsExec::ExecToLog 'sc.exe config ${SERVICE_NAME} binPath= "\"$INSTDIR\${SERVICE_EXE}\"" start= auto obj= LocalSystem'
  Pop $0
  nsExec::ExecToLog 'sc.exe description ${SERVICE_NAME} "瞬连 LinkPulse 远程桌面系统服务（提供锁屏画面、UAC 权限与局域网零配置串流）"'
  Pop $0
  nsExec::ExecToLog 'sc.exe failure ${SERVICE_NAME} reset= 86400 actions= restart/3000/restart/5000/restart/10000'
  Pop $0

  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Registry & Add/Remove Programs metadata (LinkPulse only)
  WriteRegStr HKLM "Software\LinkPulse" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "${UNINST_KEY}" "URLInfoAbout" "${APP_URL}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1

  ; Start Menu shortcuts (LinkPulse only)
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\卸载 ${APP_NAME}.lnk" "$INSTDIR\Uninstall.exe"
SectionEnd

; ============================================================================
; Section 2 (Optional, UNCHECKED by default): Transparent Opt-In SudoVDA Driver
; SudoVDA is an open-source virtual display driver self-signed by CN=sudovda@su.mk
; (NOT signed by Microsoft). When selected, executes BEFORE LinkPulseService starts!
; ============================================================================
Section /o "安装 SudoVDA 开源虚拟显示器驱动（可选，CN=sudovda@su.mk 自签证书）" SEC_SUDOVDA
  ${If} ${FileExists} "$INSTDIR\core\drivers\sudovda\SudoVDA.inf"
    DetailPrint "用户显式勾选：正在先于系统服务启动前校验 CN=sudovda@su.mk 自签证书并幂等注册 SudoVDA 开源虚拟显示器驱动..."
    nsExec::ExecToLog '"$INSTDIR\${SERVICE_EXE}" --install-sudovda --driver-dir "$INSTDIR\core\drivers\sudovda"'
    Pop $0
    DetailPrint "SudoVDA 驱动注册 helper 返回码: $0"
  ${Else}
    DetailPrint "未在 $INSTDIR\core\drivers\sudovda 检测到驱动包，跳过 SudoVDA 注册（仍可使用物理显示器）"
  ${EndIf}
SectionEnd

; ============================================================================
; Section 3: LAN Firewall Rules (Private/Domain ONLY by default) & Autostart
; ============================================================================
Section "配置专用/域网络防火墙规则与开机静默托盘自启" SEC_NET_AUTOSTART
  DetailPrint "正在配置 Windows 专用/域网络防火墙放行规则（profile=private,domain：TCP 48184,48189,48191,48210；UDP 48192,48198-48200,48210,5353）..."

  ; Clean up legacy pre-v1 firewall rule names and any previously installed public-profile rules
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Apollo TCP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Apollo UDP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Desktop (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Streaming Engine (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream TCP (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream UDP (Public LAN)"'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Desktop"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Desktop" dir=in action=allow program="$INSTDIR\${APP_EXE}" enable=yes profile=private,domain'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Streaming Engine"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Streaming Engine" dir=in action=allow program="$INSTDIR\core\linkpulse-engine.exe" enable=yes profile=private,domain'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream TCP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Stream TCP" dir=in action=allow protocol=TCP localport=48184,48189,48191,48210 enable=yes profile=private,domain'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream UDP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Stream UDP" dir=in action=allow protocol=UDP localport=48192,48198-48200,48210,5353 enable=yes profile=private,domain'
  Pop $0

  DetailPrint "正在配置开机自动在系统托盘后台运行瞬连..."
  WriteRegStr HKLM "${RUN_KEY}" "LinkPulseDesktop" '"$INSTDIR\${APP_EXE}" --minimized'
SectionEnd

; ============================================================================
; Section 4 (Optional, UNCHECKED by default): Public LAN LocalSubnet Firewall Rules
; ============================================================================
Section /o "允许公用网络同子网连接（可选，公用 Wi-Fi 请勿勾选）" SEC_PUBLIC_LAN_FW
  DetailPrint "用户显式勾选：正在添加公用网络同子网（profile=public, remoteip=localsubnet）防火墙规则..."

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Desktop (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Desktop (Public LAN)" dir=in action=allow program="$INSTDIR\${APP_EXE}" remoteip=localsubnet enable=yes profile=public'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Streaming Engine (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Streaming Engine (Public LAN)" dir=in action=allow program="$INSTDIR\core\linkpulse-engine.exe" remoteip=localsubnet enable=yes profile=public'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream TCP (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Stream TCP (Public LAN)" dir=in action=allow protocol=TCP localport=48184,48189,48191,48210 remoteip=localsubnet enable=yes profile=public'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream UDP (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Stream UDP (Public LAN)" dir=in action=allow protocol=UDP localport=48192,48198-48200,48210,5353 remoteip=localsubnet enable=yes profile=public'
  Pop $0
SectionEnd

; ============================================================================
; Section 5: Desktop Shortcut
; ============================================================================
Section "创建桌面快捷方式" SEC_DESKTOP
  SetOutPath "$INSTDIR"
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
SectionEnd

; ============================================================================
; Hidden Post-Install Section: Start LinkPulseService AFTER SudoVDA & Firewall
; ============================================================================
Section "-StartLinkPulseService"
  DetailPrint "核心组件与防火墙规则已就绪，正在启动 ${SERVICE_NAME} 系统服务..."
  nsExec::ExecToLog 'sc.exe start ${SERVICE_NAME}'
  Pop $0
SectionEnd

; Component descriptions
!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_CORE} "安装瞬连 LinkPulse 一体化桌面端、LinkPulseService 系统服务、去壳无头串流引擎、本地运行库与开源合规声明。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_SUDOVDA} "【默认不勾选 · 透明可选】SudoVDA 为开源虚拟显示器驱动，采用 CN=sudovda@su.mk 自签证书；勾选后将在启动系统服务前校验证书指纹、导入本机受信任证书库并注册虚拟显示器（卸载时自动清理导入的证书）。不勾选仍可正常使用物理显示器。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_NET_AUTOSTART} "默认仅放行「专用/域网络」(profile=private,domain) 串流与局域网发现端口（TCP 48184,48189,48191,48210；UDP 48192,48198-48200,48210,5353），并设置开机静默托盘自启。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_PUBLIC_LAN_FW} "【安全提示：默认不勾选】仅当受信任家庭/办公局域网被 Windows 误标为「公用网络」时按需勾选（限定 remoteip=localsubnet）；若常连接咖啡厅、酒店或机场等不可信公用 Wi-Fi，请保持取消勾选。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_DESKTOP} "在桌面创建「瞬连 LinkPulse」快捷方式。"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; ============================================================================
; Uninstaller
; ============================================================================
Section "Uninstall"
  ; Strictly stop and remove ONLY LinkPulseService; NEVER touch ApolloService or sunshinesvc.
  !insertmacro StopLinkPulseServiceAndWait

  ; Clean up any SudoVDA signing certificate previously imported by LinkPulse before removing binaries
  ${If} ${FileExists} "$INSTDIR\${SERVICE_EXE}"
    DetailPrint "正在检查并清理安装时导入的 SudoVDA 证书记录..."
    nsExec::ExecToLog '"$INSTDIR\${SERVICE_EXE}" --cleanup-sudovda-cert'
    Pop $0
  ${EndIf}

  DetailPrint "正在移除 ${SERVICE_NAME} 系统服务..."
  nsExec::ExecToLog 'sc.exe delete ${SERVICE_NAME}'
  Pop $0

  DetailPrint "正在清理瞬连防火墙规则与开机自启..."
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Desktop"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Desktop (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Streaming Engine"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Streaming Engine (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream TCP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream TCP (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream UDP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream UDP (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Apollo TCP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Apollo UDP"'
  Pop $0
  DeleteRegValue HKLM "${RUN_KEY}" "LinkPulseDesktop"

  Delete "$DESKTOP\${APP_NAME}.lnk"
  RMDir /r "$SMPROGRAMS\${APP_NAME}"

  Delete "$INSTDIR\linkpulse-desktop.exe"
  Delete "$INSTDIR\linkpulse-service.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  Delete "$INSTDIR\corresponding_source_manifest.json"
  Delete "$INSTDIR\CORRESPONDING-SOURCE-PROVENANCE.json"
  Delete "$INSTDIR\FFMPEG-LICENSE.txt"
  Delete "$INSTDIR\FFMPEG-README.txt"
  Delete "$INSTDIR\vcruntime140.dll"
  Delete "$INSTDIR\vcruntime140_1.dll"
  Delete "$INSTDIR\msvcp140.dll"
  Delete "$INSTDIR\avcodec*.dll"
  Delete "$INSTDIR\avutil*.dll"
  Delete "$INSTDIR\swresample*.dll"
  Delete "$INSTDIR\swscale*.dll"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR\core"
  RMDir /r "$INSTDIR\tools"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${UNINST_KEY}"
  DeleteRegKey HKLM "Software\LinkPulse"
SectionEnd
