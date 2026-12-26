; ============================================================================
; 瞬连 LinkPulse — Windows 11 一体化离线安装程序 (All-in-One NSIS Installer)
; GPL-3.0-or-later
;
; 内置打包内容（安装时零额外下载、零额外运行库安装）：
;   1. 瞬连 LinkPulse 桌面端（已集成 Windows 被控托管、免 PIN 自动配对与系统托盘）
;   2. App-Local MSVC 运行库（免装 VC++ Redistributable）
;   3. 内置 Apollo 0.4.6 离线安装包（含微软签名 SudoVDA 虚拟屏驱动 + ApolloService）
;   4. 局域网专用网络防火墙放行规则 + 可选开机托盘自启
;   5. 附带 CLI 工具（tools\linkpulse-host.exe 与 tools\linkpulse-server.exe）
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
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\LinkPulse"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"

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
VIAddVersionKey "FileDescription" "LinkPulse Windows All-in-One Installer (Desktop + Apollo + SudoVDA)"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" "GPL-3.0-or-later"

; Modern UI configuration
!define MUI_ICON "${ICON_PATH}"
!define MUI_UNICON "${ICON_PATH}"
!define MUI_ABORTWARNING
!define MUI_COMPONENTSPAGE_SMALLDESC

!define MUI_WELCOMEPAGE_TITLE "欢迎安装 瞬连 LinkPulse 一体化集成包"
!define MUI_WELCOMEPAGE_TEXT "本安装包已内置全部组件，无需您额外下载或手动安装任何依赖：$\r$\n$\r$\n• 瞬连 LinkPulse 桌面端（Apple 极简蓝白界面 + 系统托盘常驻）$\r$\n• 内置 Apollo 串流引擎与微软签名 SudoVDA 虚拟显示器驱动$\r$\n• 自动配置局域网防火墙与零 PIN 静默配对（安装后登录即可秒连）$\r$\n$\r$\n点击「下一步」继续安装。"

!define MUI_FINISHPAGE_TITLE "瞬连 LinkPulse 安装完成"
!define MUI_FINISHPAGE_TEXT "瞬连 LinkPulse 与内置 Apollo + SudoVDA 虚拟屏已全部就绪。$\r$\n$\r$\n打开瞬连后登录与 Mac 相同的账号，即可在 Mac 端免 PIN 一键秒连本机桌面。"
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
; Section 1: Core Desktop App + Integrated Windows Host (Required)
; ============================================================================
Section "瞬连 LinkPulse 桌面端与内置被控服务（必选）" SEC_CORE
  SectionIn RO

  DetailPrint "正在停止旧版运行中的瞬连进程..."
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-desktop.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-host.exe'
  Pop $0
  Sleep 400

  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}\linkpulse-desktop.exe"
  File "${STAGE_DIR}\LICENSE"
  File /nonfatal "${STAGE_DIR}\vcruntime140.dll"
  File /nonfatal "${STAGE_DIR}\vcruntime140_1.dll"
  File /nonfatal "${STAGE_DIR}\msvcp140.dll"

  SetOutPath "$INSTDIR\tools"
  File "${STAGE_DIR}\tools\linkpulse-host.exe"
  File "${STAGE_DIR}\tools\linkpulse-server.exe"
  File /nonfatal "${STAGE_DIR}\vcruntime140.dll"
  File /nonfatal "${STAGE_DIR}\vcruntime140_1.dll"
  File /nonfatal "${STAGE_DIR}\msvcp140.dll"

  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Registry & Add/Remove Programs metadata
  WriteRegStr HKLM "Software\LinkPulse" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "${UNINST_KEY}" "URLInfoAbout" "${APP_URL}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1

  ; Start Menu shortcuts
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\卸载 ${APP_NAME}.lnk" "$INSTDIR\Uninstall.exe"
SectionEnd

; ============================================================================
; Section 2: Bundled Apollo 0.4.6 + SudoVDA Virtual Display Driver (Offline)
; ============================================================================
Section "内置 Apollo 串流引擎与 SudoVDA 虚拟屏驱动（推荐）" SEC_APOLLO
  ${If} ${FileExists} "$PROGRAMFILES64\Apollo\sunshine.exe"
  ${OrIf} ${FileExists} "$PROGRAMFILES64\Apollo\apollo.exe"
    DetailPrint "检测到本机已安装 Apollo，跳过重复安装并确保后台服务已启动..."
  ${Else}
    DetailPrint "正在离线安装内置 Apollo 串流引擎与微软签名 SudoVDA 虚拟显示器驱动..."
    SetOutPath "$PLUGINSDIR"
    File "${STAGE_DIR}\Apollo-0.4.6.exe"
    ExecWait '"$PLUGINSDIR\Apollo-0.4.6.exe" /S' $0
    DetailPrint "Apollo 静默安装完成 (exit code: $0)"
    SetOutPath "$INSTDIR"
  ${EndIf}

  DetailPrint "正在确保 ApolloService 系统服务处于运行状态..."
  nsExec::ExecToLog 'sc.exe config ApolloService start= auto'
  Pop $0
  nsExec::ExecToLog 'sc.exe start ApolloService'
  Pop $0
SectionEnd

; ============================================================================
; Section 3: LAN Firewall Rules & Background Autostart
; ============================================================================
Section "配置局域网防火墙与开机静默托盘自启" SEC_NET_AUTOSTART
  DetailPrint "正在配置 Windows 防火墙放行规则（局域网直连、mDNS 发现与音视频流）..."

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Desktop"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Desktop" dir=in action=allow program="$INSTDIR\${APP_EXE}" enable=yes profile=private,domain'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Apollo TCP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Apollo TCP" dir=in action=allow protocol=TCP localport=47984,47989 enable=yes profile=private,domain'
  Pop $0

  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Apollo UDP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="LinkPulse Apollo UDP" dir=in action=allow protocol=UDP localport=47990,47998-48010 enable=yes profile=private,domain'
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
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_CORE} "安装瞬连 LinkPulse 桌面主程序、内置 Windows 被控托管服务、免 PIN 自动配对模块与附带命令行工具。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_APOLLO} "离线静默安装内置 Apollo 0.4.6（含微软签名 SudoVDA 虚拟显示器驱动与 ApolloService 锁屏可用后台服务），无需单独下载安装。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_NET_AUTOSTART} "自动放行专用/域网络串流端口（TCP 47984/47989、UDP 47990/47998-48010）并设置开机静默托盘自启。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_DESKTOP} "在桌面创建「瞬连 LinkPulse」快捷方式。"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; ============================================================================
; Uninstaller
; ============================================================================
Section "Uninstall"
  DetailPrint "正在停止瞬连 LinkPulse..."
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-desktop.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM linkpulse-host.exe'
  Pop $0
  Sleep 400

  DetailPrint "正在清理防火墙规则与开机自启..."
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Desktop"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Apollo TCP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="LinkPulse Apollo UDP"'
  Pop $0
  DeleteRegValue HKLM "${RUN_KEY}" "LinkPulseDesktop"

  Delete "$DESKTOP\${APP_NAME}.lnk"
  RMDir /r "$SMPROGRAMS\${APP_NAME}"

  Delete "$INSTDIR\linkpulse-desktop.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\vcruntime140.dll"
  Delete "$INSTDIR\vcruntime140_1.dll"
  Delete "$INSTDIR\msvcp140.dll"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR\tools"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${UNINST_KEY}"
  DeleteRegKey HKLM "Software\LinkPulse"
SectionEnd
