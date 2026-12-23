; Remox per-user installer for the native Rust single-binary Windows build.
; Data in %USERPROFILE%\.netshell and %LOCALAPPDATA%\Remox-Preview is kept outside the install directory.

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "${__FILEDIR__}\RemoxRunning.nsh"

!ifndef APP_VERSION
  !error "APP_VERSION must be passed to makensis"
!endif
!ifndef SOURCE_DIR
  !error "SOURCE_DIR must be passed to makensis"
!endif
!ifndef OUTPUT_DIR
  !error "OUTPUT_DIR must be passed to makensis"
!endif

Name "Remox"
OutFile "${OUTPUT_DIR}\Remox-${APP_VERSION}-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\Remox"
RequestExecutionLevel user
Unicode true
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

!define MUI_ICON "${__FILEDIR__}\..\assets\remox.ico"
!define MUI_UNICON "${__FILEDIR__}\..\assets\remox.ico"
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${__FILEDIR__}\..\LICENSE"
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\Remox.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Remox"
!define MUI_PAGE_CUSTOMFUNCTION_SHOW FinishPageShow
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

VIProductVersion "0.1.0.0"
VIFileVersion "0.1.0.0"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductName" "Remox"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileDescription" "Remox Setup"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileVersion" "0.1.0.0"
VIAddVersionKey /LANG=${LANG_ENGLISH} "LegalCopyright" "GPL-3.0-only"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductVersion" "${APP_VERSION}"

Var VcRedistMissing

Function CheckVcRedistX64
  StrCpy $VcRedistMissing "0"
  ${DisableX64FSRedirection}
  ${IfNot} ${FileExists} "$SYSDIR\msvcp140.dll"
  ${OrIfNot} ${FileExists} "$SYSDIR\vcruntime140.dll"
    StrCpy $VcRedistMissing "1"
  ${EndIf}
  ${EnableX64FSRedirection}
FunctionEnd

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Remox requires 64-bit Windows."
    Abort
  ${EndIf}

  Call CheckVcRedistX64
  ${If} $VcRedistMissing == "1"
    MessageBox MB_YESNOCANCEL|MB_ICONEXCLAMATION \
      "Remox requires the Microsoft Visual C++ 2015-2022 Redistributable (x64) (MSVCP140.dll was not found on this PC).$\r$\n$\r$\n- Click Yes to download the official Microsoft installer and exit setup for now.$\r$\n- Click No to continue installing Remox anyway (install the Visual C++ Redistributable before launching Remox).$\r$\n- Click Cancel to exit setup." \
      /SD IDNO IDYES open_vcredist IDNO continue_install
    Abort
    open_vcredist:
      ExecShell "open" "https://aka.ms/vs/17/release/vc_redist.x64.exe"
      Abort
    continue_install:
  ${EndIf}
FunctionEnd

Function FinishPageShow
  Call CheckVcRedistX64
  ${If} $VcRedistMissing == "1"
    SendMessage $mui.FinishPage.Run ${BM_SETCHECK} ${BST_UNCHECKED} 0
  ${EndIf}
FunctionEnd

!insertmacro REMOX_REQUIRE_CLOSED ""
!insertmacro REMOX_REQUIRE_CLOSED "un."

Section "Remox" SecRemox
  SectionIn RO
  SetShellVarContext current
  Call RequireRemoxClosed
  !insertmacro REMOX_CLEAN_PAYLOAD
  SetOutPath "$INSTDIR"
  File /r "${SOURCE_DIR}\*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateDirectory "$SMPROGRAMS\Remox"
  CreateShortcut "$SMPROGRAMS\Remox\Remox.lnk" "$INSTDIR\Remox.exe" "" "$INSTDIR\Remox.exe" 0
  CreateShortcut "$SMPROGRAMS\Remox\Uninstall Remox.lnk" "$INSTDIR\Uninstall.exe"

  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Remox" "DisplayName" "Remox"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Remox" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Remox" "Publisher" "Remox"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Remox" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Remox" "DisplayIcon" "$INSTDIR\Remox.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Remox" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Remox" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Remox" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Remox" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  Call un.RequireRemoxClosed
  Delete "$SMPROGRAMS\Remox\Remox.lnk"
  Delete "$SMPROGRAMS\Remox\Uninstall Remox.lnk"
  RMDir "$SMPROGRAMS\Remox"

  Delete "$INSTDIR\Remox.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  RMDir /r "$INSTDIR\licenses"
  RMDir /r "$INSTDIR\_internal"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Remox"
  ; Intentionally do not remove $PROFILE\.netshell or any user session data.
SectionEnd
