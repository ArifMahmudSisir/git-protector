; Git Protector installer (NSIS). Built by packaging/build-installers.sh.
; Per-user install: no admin rights needed, and git's global hooks are per-user anyway.

Unicode true
!include "MUI2.nsh"
!include "FileFunc.nsh"

!ifndef VERSION
  !define VERSION "1.2.0"
!endif
!ifndef SRC
  !define SRC "../../dist/GitProtector"
!endif
!define APP "Git Protector"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\GitProtector"

Name "${APP}"
OutFile "../../dist/GitProtector-Setup-${VERSION}.exe"
InstallDir "$LOCALAPPDATA\Programs\GitProtector"
InstallDirRegKey HKCU "Software\GitProtector" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
BrandingText "${APP} ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APP}"
VIAddVersionKey "FileDescription" "${APP} installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "Arif Mahmud Sisir"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 Arif Mahmud Sisir"

!define MUI_ICON "../icon.ico"
!define MUI_UNICON "../icon.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TEXT "This installs ${APP} ${VERSION}.$\r$\n$\r$\nIt scans every git push, fetch, pull and clone on this Windows account and blocks malware, such as hidden VS Code auto-run tasks.$\r$\n$\r$\nGit for Windows 2.28 or newer must be installed."
!define MUI_FINISHPAGE_RUN "$INSTDIR\GitProtector.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Open ${APP}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; "/S /UPDATE": started by the app itself. Keeps the user's choices and opens the app again.
Var Updating

Section "${APP} (required)" SecMain
  SectionIn RO
  ; Close a running copy so its files can be replaced.
  nsExec::Exec 'taskkill /F /IM GitProtector.exe'
  Pop $0
  ; A scan that is running now ends, and git then stops that push or fetch (to be safe).
  nsExec::Exec 'taskkill /F /IM gitprotector-cli.exe'
  Pop $0
  Sleep 1000
  SetOutPath "$INSTDIR"
  File "${SRC}/GitProtector.exe"
  File "${SRC}/README.md"
  File "${SRC}/FILES.sha256"
  RMDir /r "$INSTDIR\scanner"
  SetOutPath "$INSTDIR\scanner"
  File /r "${SRC}/scanner/*"
  SetOutPath "$INSTDIR"

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\GitProtector" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "Arif Mahmud Sisir"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\GitProtector.exe"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1

  CreateDirectory "$SMPROGRAMS\${APP}"
  CreateShortcut "$SMPROGRAMS\${APP}\${APP}.lnk" "$INSTDIR\GitProtector.exe"
  CreateShortcut "$SMPROGRAMS\${APP}\Uninstall ${APP}.lnk" "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Turn protection on now" SecProtect
  nsExec::ExecToLog '"$INSTDIR\scanner\gitprotector-cli.exe" install'
  Pop $0
  StrCmp $0 "0" +2
    MessageBox MB_ICONEXCLAMATION "Could not turn protection on (is Git installed?). Open ${APP} and click 'Turn protection on'." /SD IDOK
SectionEnd

Section "Desktop shortcut" SecDesktop
  CreateShortcut "$DESKTOP\${APP}.lnk" "$INSTDIR\GitProtector.exe"
SectionEnd

Section "Start when I log in" SecAutostart
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "GitProtector" '"$INSTDIR\GitProtector.exe" --background'
SectionEnd

Function .onInit
  StrCpy $Updating "0"
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/UPDATE" $1
  IfErrors done
    StrCpy $Updating "1"
    !insertmacro UnselectSection ${SecProtect}
    !insertmacro UnselectSection ${SecDesktop}
    !insertmacro UnselectSection ${SecAutostart}
  done:
FunctionEnd

Function .onInstSuccess
  StrCmp $Updating "1" 0 +2
    Exec '"$INSTDIR\GitProtector.exe" --background'
FunctionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "The app and the scanner used by git."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecProtect} "Scan every push, fetch, pull and clone of this Windows account from now on."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "Put a shortcut on the desktop."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAutostart} "Start minimized at login, so watched repositories keep being checked."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  nsExec::Exec 'taskkill /F /IM GitProtector.exe'
  ; Restore the user's previous git hooks setting before the scanner disappears.
  nsExec::ExecToLog '"$INSTDIR\scanner\gitprotector-cli.exe" uninstall'
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "GitProtector"
  Delete "$DESKTOP\${APP}.lnk"
  RMDir /r "$SMPROGRAMS\${APP}"
  RMDir /r "$INSTDIR\scanner"
  Delete "$INSTDIR\GitProtector.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\FILES.sha256"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${UNINST_KEY}"
  DeleteRegKey HKCU "Software\GitProtector"
SectionEnd
