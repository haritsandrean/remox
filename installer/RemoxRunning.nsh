; Remox yang masih berjalan mengunci Remox.exe atau proses QtWebEngineProcess.exe dari versi
; PyQt6 sebelumnya di _internal. Penimpaan atau penghapusan yang dilanjutkan sebagian dapat
; meninggalkan instalasi campuran, jadi pemeriksaan dilakukan sebelum berkas pertama disentuh.
; Berkas yang dapat dibuka untuk ditulis berarti tidak sedang dipakai proses mana pun.
; Pada mode senyap (/S) pemasangan dibatalkan bila Remox masih berjalan.

; Pembaruan dari versi PyQt6 ke build Rust native membersihkan sisa folder _internal dan
; licenses sesudah pemeriksaan di atas lolos; data pengguna di %USERPROFILE%\.netshell dan
; %LOCALAPPDATA%\Remox-Preview tetap utuh di luar direktori instalasi.
!macro REMOX_CLEAN_PAYLOAD
  DetailPrint "Removing files from the previous version..."
  RMDir /r "$INSTDIR\_internal"
  RMDir /r "$INSTDIR\licenses"
!macroend

!macro REMOX_LOCKED PATH RESULT
  ${If} ${FileExists} "${PATH}"
    ClearErrors
    FileOpen $1 "${PATH}" a
    ${If} ${Errors}
      StrCpy ${RESULT} "locked"
    ${Else}
      FileClose $1
    ${EndIf}
  ${EndIf}
!macroend

!macro REMOX_REQUIRE_CLOSED PREFIX
Function ${PREFIX}RequireRemoxClosed
  DetailPrint "Checking that Remox is closed..."
  ${Do}
    StrCpy $0 ""
    !insertmacro REMOX_LOCKED "$INSTDIR\Remox.exe" $0
    !insertmacro REMOX_LOCKED "$INSTDIR\_internal\PyQt6\Qt6\bin\QtWebEngineProcess.exe" $0
    ${If} $0 == ""
      Return
    ${EndIf}
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Remox is still running.$\r$\n$\r$\nClose every Remox window, wait a few seconds, then click Retry.$\r$\nCancel stops without changing the installed files." /SD IDCANCEL IDRETRY retry
    DetailPrint "Stopped: Remox is still running."
    Abort
    retry:
  ${Loop}
FunctionEnd
!macroend
