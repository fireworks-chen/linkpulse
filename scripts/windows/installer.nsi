; ============================================================================
; 瞬连 LinkPulse — Windows 11 一体化离线安装程序 (All-in-One NSIS Installer)
; GPL-3.0-or-later
;
; 内置打包内容（单应用一体化，对外零第三方品牌、零额外运行库安装）：
;   1. 瞬连 LinkPulse 桌面端（Apple 极简蓝白界面、主控 + 被控融合与系统托盘）
;   2. LinkPulseService.exe 系统服务（Session 0 锁屏/UAC/SendSAS + Named Pipe IPC）
;   3. 去壳无头串流引擎（$INSTDIR\core\linkpulse-engine.exe、DirectX 着色器与原样签名 SudoVDA 驱动）
;   4. App-Local MSVC 运行库与可选预编译 FFmpeg 解码 DLL（免装 VC++ Redistributable）
;   5. 完整局域网防火墙放行规则（TCP 48184,48189,48191,48210 / UDP 48198-48200,48210,5353）
;   6. C:\ProgramData\LinkPulse\{engine,logs} 严格 ACL 保护与 SoftwareSASGeneration = 1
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
!define MUI_WELCOMEPAGE_TEXT "本安装包已内置全部核心组件，开箱即用，无需额外下载或安装运行库：$\r$\n$\r$\n• 瞬连 LinkPulse 一体化桌面端（主控 + 被控融合、局域网零账号自动发现）$\r$\n• 内置 LinkPulseService 系统服务与去壳无头串流引擎（锁屏/UAC/Ctrl+Alt+Del 支持）$\r$\n• 静默注册原样微软签名 SudoVDA 虚拟显示器驱动与完整局域网防火墙规则$\r$\n$\r$\n点击「下一步」继续安装。"

!define MUI_FINISHPAGE_TITLE "瞬连 LinkPulse 安装完成"
!define MUI_FINISHPAGE_TEXT "瞬连 LinkPulse 桌面端、系统被控服务与 SudoVDA 虚拟显示器已全部就绪。$\r$\n$\r$\n打开瞬连即可在局域网内自动发现同网段设备，点击配对确认即可享受超低延迟原生远控。"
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
; Section 1: Core Desktop App + LinkPulseService + De-shelled Engine (Required)
; ============================================================================
Section "瞬连 LinkPulse 桌面端与内置系统被控服务（必选）" SEC_CORE
  SectionIn RO

  DetailPrint "正在停止旧版运行中的瞬连进程与 LinkPulseService 服务..."
  ; NOTE: Strictly stop ONLY LinkPulse's own service/processes; NEVER touch ApolloService or sunshinesvc.
  nsExec::ExecToLog 'sc.exe stop ${SERVICE_NAME}'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-desktop.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-host.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-engine.exe'
  Pop $0
  Sleep 600

  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}\linkpulse-desktop.exe"
  File "${STAGE_DIR}\linkpulse-service.exe"
  File "${STAGE_DIR}\LICENSE"

  ; App-Local MSVC CRT runtime DLLs (zero VC++ Redistributable dependency)
  File /nonfatal "${STAGE_DIR}\vcruntime140.dll"
  File /nonfatal "${STAGE_DIR}\vcruntime140_1.dll"
  File /nonfatal "${STAGE_DIR}\msvcp140.dll"

  ; Optional prebuilt FFmpeg decoder DLLs (libavcodec / libavutil / libswresample / libswscale)
  File /nonfatal "${STAGE_DIR}\avcodec*.dll"
  File /nonfatal "${STAGE_DIR}\avutil*.dll"
  File /nonfatal "${STAGE_DIR}\swresample*.dll"
  File /nonfatal "${STAGE_DIR}\swscale*.dll"

  ; Bundled de-shelled headless streaming engine + DirectX shaders + byte-for-byte intact SudoVDA files
  SetOutPath "$INSTDIR\core"
  !ifdef HAS_CORE_ENGINE
    File /r "${STAGE_DIR}\core\*.*"
  !else
    File /nonfatal /r "${STAGE_DIR}\core\*.*"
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

  ; Register and start LinkPulseService (never deletes or modifies ApolloService / sunshinesvc)
  DetailPrint "正在注册并启动 ${SERVICE_NAME} 系统服务..."
  nsExec::ExecToLog 'sc.exe create ${SERVICE_NAME} binPath= "\"$INSTDIR\${SERVICE_EXE}\"" start= auto DisplayName= "LinkPulse Remote Host Service"'
  Pop $0
  nsExec::ExecToLog 'sc.exe config ${SERVICE_NAME} binPath= "\"$INSTDIR\${SERVICE_EXE}\"" start= auto obj= LocalSystem'
  Pop $0
  nsExec::ExecToLog 'sc.exe description ${SERVICE_NAME} "瞬连 LinkPulse 远程桌面系统服务（提供锁屏画面、UAC 权限与局域网零配置串流）"'
  Pop $0
  nsExec::ExecToLog 'sc.exe failure ${SERVICE_NAME} reset= 86400 actions= restart/3000/restart/5000/restart/10000'
  Pop $0
  nsExec::ExecToLog 'sc.exe start ${SERVICE_NAME}'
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
; Section 2: Silent Idempotent SudoVDA Virtual Display Driver Registration
; ============================================================================
Section "注册内置微软签名 SudoVDA 虚拟显示器驱动（推荐）" SEC_SUDOVDA
  ${If} ${FileExists} "$INSTDIR\core\drivers\sudovda\SudoVDA.inf"
    DetailPrint "正在使用 Win32 Crypt32 证书接口与幂等驱动检测静默注册 SudoVDA 虚拟显示器..."
    nsExec::ExecToLog '"$INSTDIR\${SERVICE_EXE}" --install-sudovda --driver-dir "$INSTDIR\core\drivers\sudovda"'
    Pop $0
    DetailPrint "SudoVDA 驱动注册 helper 返回码: $0"
  ${Else}
    DetailPrint "未在 $INSTDIR\core\drivers\sudovda 检测到驱动包，跳过 SudoVDA 注册（仍可使用物理显示器）"
  ${EndIf}
SectionEnd

; ============================================================================
; Section 3: LAN Firewall Rules (Private/Domain + Public LocalSubnet) & Autostart
; ============================================================================
Section "配置完整局域网防火墙与开机静默托盘自启" SEC_NET_AUTOSTART
  DetailPrint "正在配置 Windows 防火墙放行规则（专用/域网络及公用网络同子网：TCP 48184,48189,48191,48210；UDP 48192,48198-48200,48210,5353）..."

  ; Clean up legacy pre-v1 firewall rule names if upgrading
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Apollo TCP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Apollo UDP"'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Desktop"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Desktop" dir=in action=allow program="$INSTDIR\${APP_EXE}" enable=yes profile=private,domain'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Desktop (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Desktop (Public LAN)" dir=in action=allow program="$INSTDIR\${APP_EXE}" remoteip=localsubnet enable=yes profile=public'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Streaming Engine"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Streaming Engine" dir=in action=allow program="$INSTDIR\core\linkpulse-engine.exe" enable=yes profile=private,domain'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Streaming Engine (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Streaming Engine (Public LAN)" dir=in action=allow program="$INSTDIR\core\linkpulse-engine.exe" remoteip=localsubnet enable=yes profile=public'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream TCP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Stream TCP" dir=in action=allow protocol=TCP localport=48184,48189,48191,48210 enable=yes profile=private,domain'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream TCP (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Stream TCP (Public LAN)" dir=in action=allow protocol=TCP localport=48184,48189,48191,48210 remoteip=localsubnet enable=yes profile=public'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream UDP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Stream UDP" dir=in action=allow protocol=UDP localport=48192,48198-48200,48210,5353 enable=yes profile=private,domain'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Stream UDP (Public LAN)"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Stream UDP (Public LAN)" dir=in action=allow protocol=UDP localport=48192,48198-48200,48210,5353 remoteip=localsubnet enable=yes profile=public'
  Pop $0

  DetailPrint "正在配置开机自动在系统托盘后台运行瞬连..."
  WriteRegStr HKLM "${RUN_KEY}" "LinkPulseDesktop" '"$INSTDIR\${APP_EXE}" --minimized'
SectionEnd

; ============================================================================
; Section 4: Desktop Shortcut
; ============================================================================
Section "创建桌面快捷方式" SEC_DESKTOP
  SetOutPath "$INSTDIR"
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
SectionEnd

; Component descriptions
!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_CORE} "安装瞬连 LinkPulse 一体化桌面端、LinkPulseService 系统服务、去壳无头串流引擎与本地运行库。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_SUDOVDA} "静默幂等注册原样微软签名 SudoVDA 虚拟显示器驱动，支持合盖/无屏高刷串流与主控端原生分辨率匹配。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_NET_AUTOSTART} "自动放行专用/域网络串流与局域网发现端口（TCP 48184,48189,48191,48210；UDP 48198-48200,48210,5353）并设置开机静默托盘自启。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_DESKTOP} "在桌面创建「瞬连 LinkPulse」快捷方式。"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; ============================================================================
; Uninstaller
; ============================================================================
Section "Uninstall"
  DetailPrint "正在停止并移除 ${SERVICE_NAME} 系统服务与瞬连进程..."
  ; Strictly stop and remove ONLY LinkPulseService; NEVER touch ApolloService or sunshinesvc.
  nsExec::ExecToLog 'sc.exe stop ${SERVICE_NAME}'
  Pop $0
  Sleep 800
  nsExec::ExecToLog 'sc.exe delete ${SERVICE_NAME}'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-desktop.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-host.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-engine.exe'
  Pop $0
  Sleep 400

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
