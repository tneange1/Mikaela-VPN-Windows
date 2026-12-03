; Переход с прежней версии (Electron): удаляем её тихо, данные (%APPDATA%\Mikaela VPN) остаются.
; Ключ удаления electron-builder: UUID v5 от appId xyz.mikaelavpn.client.
!macro NSIS_HOOK_PREINSTALL
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\8f016af3-e7a1-5d1e-8f1a-6504b59ec526" "QuietUninstallString"
  StrCmp $0 "" +3 0
    DetailPrint "Удаляю прежнюю версию Mikaela VPN"
    ExecWait '$0 --updated'
  ReadRegStr $0 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\8f016af3-e7a1-5d1e-8f1a-6504b59ec526" "QuietUninstallString"
  StrCmp $0 "" +3 0
    DetailPrint "Удаляю прежнюю версию Mikaela VPN"
    ExecWait '$0 --updated'
!macroend

; Обновление из прежней версии (electron-updater запускает установщик с --force-run): запускаем приложение после установки
!include "FileFunc.nsh"
!macro NSIS_HOOK_POSTINSTALL
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "--force-run" $R1
  IfErrors +2 0
    Exec '"$INSTDIR\Mikaela VPN.exe"'
!macroend
